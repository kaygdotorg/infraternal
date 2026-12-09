// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Nothing that scrolls under a page's title draws through the title's words (#691, 2026-12-09).
 *
 * On a phone the page's heading becomes sticky words at the top of the page, and the page's rows scroll up under them. The band
 * there is a light 4 px blur with no wash (owner, 2026-12-06: no fade at the top), so a row passing under the words drew its text
 * straight through them: "Join keys" over "Created … Nov 19". The words now stand on the floating pill's glass. On a desktop the
 * window's title pill in the header plays the same part.
 *
 * The check scans each page from the top to its end in 12 px steps. At every step it takes the words' ink (a Range over their
 * text) and every text box of the page's content. A text box that crosses the ink counts as drawn through the words unless that
 * part lies inside a backing that hides it: an element of the words (or their pill) with a fill and a backdrop blur, whose box
 * holds the crossing. The count must be 0 on the phone and the desktop, in Ink and Paper. The desktop is marked as expected to
 * fail until the header's heading gets a backing (see the test).
 */
import { expect, test, type Browser, type Page } from "playwright/test";

/** One crossing of a content text box over the title's words, for the failure message. */
interface Crossing { readonly at: number; readonly words: string; readonly text: string }

/** A context sized `width` x `height`, with touch when it is phone-sized. */
async function pageFor(browser: Browser, width: number, height: number): Promise<Page> {
  const phone = width < 640;
  const context = await browser.newContext({ viewport: { width, height }, ...(phone ? { hasTouch: true, isMobile: true } : {}) });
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
function scan(step: number): Promise<{ steps: number; crossings: Crossing[] }> {
  /** Waits two frames, so the scroll-linked hand-off of the sticky words has settled. */
  const frames = (): Promise<void> => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())));
  const scroller = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-body > .sh-content")].find((el) => el.getClientRects().length)!;
  const body = scroller.parentElement!;
  /** The title's words on screen now: the phone's sticky words once shown, otherwise the window's title pill in the header. */
  const words = (): HTMLElement | undefined => {
    const sticky = body.parentElement?.querySelector<HTMLElement>(".sh-compact-title .sh-compact-text");
    if (sticky?.getClientRects().length && Number(getComputedStyle(sticky).opacity) > 0.05) return sticky;
    const pill = scroller.closest(".ui-window")?.querySelector<HTMLElement>(".ui-window-head .ui-window-pill");
    return pill?.getClientRects().length ? pill : undefined;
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
  const inside = (a: DOMRect, b: DOMRect): boolean => a.left >= b.left - 0.5 && a.right <= b.right + 0.5 && a.top >= b.top - 0.5 && a.bottom <= b.bottom + 0.5;
  return (async () => {
    const crossings: Crossing[] = [];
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
        const walker = document.createTreeWalker(scroller, NodeFilter.SHOW_TEXT);
        for (let node = walker.nextNode(); node; node = walker.nextNode()) {
          if (!node.textContent?.trim()) continue;
          const parent = node.parentElement!;
          if (!parent.getClientRects().length || getComputedStyle(parent).visibility === "hidden" || Number(getComputedStyle(parent).opacity) < 0.05) continue;
          const range = document.createRange();
          range.selectNodeContents(node);
          for (const r of range.getClientRects()) {
            const left = Math.max(r.left, box.left), right = Math.min(r.right, box.right), top = Math.max(r.top, box.top), bottom = Math.min(r.bottom, box.bottom);
            if (right - left < 1 || bottom - top < 1) continue;
            const crossing = new DOMRect(left, top, right - left, bottom - top);
            if (backs.some((b) => inside(crossing, b))) continue;
            crossings.push({ at, words: (title.textContent ?? "").trim(), text: (node.textContent ?? "").trim().slice(0, 40) });
          }
        }
      }
      if (at >= end) break;
    }
    return { steps, crossings };
  })();
}

/** Pages of the shared rows: Appearance (long: preset cards and colours), the access rules, the host list and Developer. */
const PAGES = ["#/settings/themes", "#/mesh/access-rules", "#/console", "#/settings/developer"];

for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) for (const theme of ["ink", "paper"]) {
  test(`no text that scrolls under the title draws through its words, ${label}, ${theme}`, async ({ browser }) => {
    test.setTimeout(240_000);
    // Open on #691 (2026-12-09): on a desktop the title in the header is the page heading standing in for the pill (D432), drawn
    // with no backing on purpose, so rows scrolling under the header cross it (77 text boxes on Appearance). Giving it one changes
    // the approved header and waits for the owner's call. Expected to fail until then; it turns red the day it passes.
    test.fail(label === "desktop", "the desktop header heading has no backing yet (#691)");
    const page = await pageFor(browser, width, height);
    let walked = 0;
    for (const hash of PAGES) {
      await open(page, hash, theme);
      const { steps, crossings } = await page.evaluate(scan, 12);
      // A page shorter than the screen has one step; the pages together must scroll, or the scan proved nothing.
      walked += steps - 1;
      expect.soft(crossings.slice(0, 8), `${hash}: ${crossings.length} text boxes drawn through the title's words`).toEqual([]);
    }
    expect(walked, "the scan scrolled at least one page").toBeGreaterThan(10);
    await page.context().close();
  });
}
