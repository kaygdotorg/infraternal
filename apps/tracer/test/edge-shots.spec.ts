// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The scroll edges show and hide at the ends of the sidebar and the palette, in the built app (#1031, #1016).
 *
 * #1031 changed how edges are laid and moved (all read before any is written) and how they follow their scroller's children.
 * This spec scrolls each edged scroller of the sidebar and the palette to its top, its middle and its end, at a desktop width
 * (a short window, so the sidebar's two lists share one scroller) and at a phone width (the slide-over sidebar), and checks
 * that each edge with a length shows exactly while content is beyond its side. The test double has too few hosts for the
 * sidebar to scroll, so the spec appends copies of a scroller's own rows until it does: that is a child change, so it also
 * checks that the edges follow one (`rewatchChildren`) in the built app. It saves a screenshot of each state under
 * `edge-shots/` in the evidence folder for review: the pictures are for people, the attributes are the check.
 */
import { expect, test, type Browser, type Page } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** What one edged scroller shows now: its scroll position and range, and per side whether its edge has a length and is on. */
interface EdgeState { top: number; range: number; edges: Record<"top" | "bottom", { length: number; on: boolean } | undefined> }

/** A page in a context sized `width` x `height`, with touch when it is phone-sized. */
async function pageFor(browser: Browser, width: number, height: number): Promise<Page> {
  const phone = width < 640;
  const context = await browser.newContext({ viewport: { width, height }, ...(phone ? { hasTouch: true, isMobile: true } : {}) });
  return context.newPage();
}

/** Opens the product shell over a fresh test double and waits for its first window. */
async function open(page: Page): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink");
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 90_000 });
}

/**
 * Reads the state of the scroller `selector` and of the edges laid on it. An edge is placed right after its scroller
 * (`attachEdge`), with its shield after it when it has one, so the edges are the siblings that follow it.
 */
function stateOf(page: Page, selector: string): Promise<EdgeState> {
  return page.evaluate((sel) => {
    const scroller = [...document.querySelectorAll<HTMLElement>(sel)].find((el) => el.getClientRects().length)!;
    const edges: EdgeState["edges"] = { top: undefined, bottom: undefined };
    for (let next = scroller.nextElementSibling; next?.matches(".ui-edge, .ui-edge-shield"); next = next.nextElementSibling) {
      if (!next.matches(".ui-edge")) continue;
      const side = (next as HTMLElement).dataset.side as "top" | "bottom";
      edges[side] = { length: (next as HTMLElement).offsetHeight, on: next.hasAttribute("data-on") };
    }
    return { top: scroller.scrollTop, range: scroller.scrollHeight - scroller.clientHeight, edges };
  }, selector);
}

/** Scrolls the visible scroller `selector` to `where` of its range (0 top, 1 end) the way a person does, with a scroll event. */
async function scrollTo(page: Page, selector: string, where: number): Promise<void> {
  await page.evaluate(([sel, at]) => {
    const scroller = [...document.querySelectorAll<HTMLElement>(sel as string)].find((el) => el.getClientRects().length)!;
    scroller.scrollTop = Math.round((scroller.scrollHeight - scroller.clientHeight) * (at as number));
  }, [selector, where] as const);
}

/**
 * Appends copies of the visible scroller's own rows (hidden from assistive tech, without ids) until it scrolls, so the
 * pictures show real rows passing under the edges. At most four rounds.
 */
async function fill(page: Page, selector: string): Promise<void> {
  await page.evaluate((sel) => {
    const scroller = [...document.querySelectorAll<HTMLElement>(sel)].find((el) => el.getClientRects().length)!;
    const rows = [...scroller.children];
    for (let round = 0; round < 4 && scroller.scrollHeight - scroller.clientHeight <= 40; round++) {
      for (const row of rows) {
        const copy = row.cloneNode(true) as HTMLElement;
        copy.dataset.testFiller = "";
        copy.setAttribute("aria-hidden", "true");
        for (const named of [copy, ...copy.querySelectorAll("[id]")]) named.removeAttribute("id");
        scroller.append(copy);
      }
    }
  }, selector);
}

/**
 * Walks the scroller `selector` from its top to its end and back to its middle. At each stop it waits until each edge with
 * a length shows exactly while content is beyond its side, and saves a screenshot. Fails when the scroller does not scroll
 * at this size, since then the check would prove nothing.
 */
async function walk(page: Page, selector: string, name: string): Promise<void> {
  await fill(page, selector);
  // The filler's arrival reaches the edges through their child watch, after this call; wait for the range to grow.
  await expect.poll(async () => (await stateOf(page, selector)).range).toBeGreaterThan(40);
  const first = await stateOf(page, selector);
  expect(first.range, `${name}: the scroller holds more than it shows`).toBeGreaterThan(40);
  expect(first.edges.top ?? first.edges.bottom, `${name}: edges are laid on it`).toBeDefined();
  for (const [stop, where] of [["top", 0], ["end", 1], ["middle", 0.5]] as const) {
    await scrollTo(page, selector, where);
    await expect.poll(async () => {
      const state = await stateOf(page, selector);
      const wrong: string[] = [];
      const beyond = { top: state.top > 0.5, bottom: state.top < state.range - 0.5 };
      for (const side of ["top", "bottom"] as const) {
        const edge = state.edges[side];
        if (edge && edge.length > 0 && edge.on !== beyond[side]) wrong.push(`${side} ${edge.on ? "on" : "off"} at ${state.top}/${state.range}`);
      }
      return wrong;
    }, { message: `${name} at its ${stop}: each edge shows exactly while content is beyond it` }).toEqual([]);
    await page.screenshot({ path: tracerEvidencePath("edge-shots", `${name}-${stop}.png`) });
  }
}

/** Opens the palette and fills its results with every command, so they scroll. */
async function openPalette(page: Page): Promise<void> {
  await page.keyboard.press("Control+Shift+K");
  await expect(page.locator("#palette")).toBeVisible();
  await expect(page.locator("#palette-results .result").first()).toBeVisible();
}

test("a short desktop window: the sidebar's shared scroller and the palette show their edges only while content is beyond", async ({ browser }) => {
  const page = await pageFor(browser, 1440, 520);
  await open(page);
  await expect(page.locator(".sh-sidebar[data-one-scroll]")).toBeAttached();
  await walk(page, ".sh-sidebar .sh-scroll", "desktop-sidebar");
  await openPalette(page);
  await walk(page, "#palette-results", "desktop-palette");
  await page.context().close();
});

test("a phone: the slide-over sidebar and the palette show their edges only while content is beyond", async ({ browser }) => {
  const page = await pageFor(browser, 393, 600);
  await open(page);
  await page.locator(".sh-dock").getByRole("button", { name: /^Show sidebar/ }).click({ timeout: 10_000 });
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toBeAttached();
  // The slide-over has come to rest when the sidebar's box stops moving between two frames.
  await expect.poll(() => page.evaluate(() => new Promise<boolean>((done) => {
    const box = (): string => JSON.stringify(document.querySelector(".sh-root .sh-sidebar")!.getBoundingClientRect());
    const before = box();
    requestAnimationFrame(() => requestAnimationFrame(() => done(box() === before)));
  }))).toBe(true);
  await walk(page, ".sh-sidebar .sh-scroll", "phone-sidebar");
  await page.keyboard.press("Escape");
  await openPalette(page);
  await walk(page, "#palette-results", "phone-palette");
  await page.context().close();
});
