// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The desktop shell at every width from a phone to a small laptop (#691, owner 2026-12-09: "at narrow widths on the production
 * app this state should not be possible"). A sidebar width saved from a drag was clamped in script before the sidebar was in the
 * document, so the page loaded with a 0 px sidebar column and a 24 px strip of sidebar padding over the page's left edge.
 *
 * At each width the shell must be in one of its three defined states, and nothing on the page may sit under the sidebar:
 * - phone (below 640 px): no sidebar column; the drawer is off screen until it is opened;
 * - desktop, sidebar open: the column is between its min token and the smaller of its max token and half the window, and the
 *   page starts at the sidebar's right edge;
 * - desktop, sidebar closed: no column; the page starts at the window's left edge and its first title clears the open button.
 *
 * With a saved width, the shell is checked after fresh loads across the range (the case that broke) and at every 10 px step while
 * the window is resized live, both ways, with the sidebar open and closed. With the standard width, after a few fresh loads. It runs in Chromium and, where the
 * host can start it, WebKit (it is skipped where WebKit's libraries are missing).
 */
import { expect, test, type Browser, type Page } from "playwright/test";
import { webkit } from "playwright";
import { tracerEvidencePath } from "./evidence-path";

/** The widths swept live, in CSS pixels: 600 to 1100 in 10 px steps. */
const WIDTHS = Array.from({ length: 51 }, (_, index) => 600 + index * 10);
/**
 * The widths loaded fresh with a saved width: both sides of the phone breakpoint, the owner's 850-900 px window and the ends.
 * A load behind the test latency proxy takes about 6 s and the fault was the same at every width, so loads sample the range and
 * the live sweep takes every step.
 */
const LOADED = [600, 630, 640, 650, 700, 750, 800, 850, 900, 1000, 1100];
/** The widths loaded fresh with the standard width, which writes no column of its own. */
const LOADED_STANDARD = [600, 640, 900, 1100];
/** The phone breakpoint of the shell (`narrow` in shell/index.ts). */
const PHONE_BELOW = 640;
/** A width the person once dragged the sidebar to (pixels at 100% UI size), as `sidebar.ts` saves it. */
const SAVED_WIDTH = "300";

/** Where the shell is at one width: its state and the boxes the checks compare. */
interface Geometry {
  width: number;
  state: "phone" | "open" | "closed";
  sidebar: { left: number; right: number; width: number; visible: boolean };
  main: { left: number; right: number };
  /** The token limits in pixels at the current UI size. */
  min: number;
  max: number;
  /** The open button's right edge when it is drawn, else 0. */
  openRight: number;
  /** The left edge of the first window's title pill. */
  pillLeft: number;
  /** Visible text on the page that starts left of where the page may draw, with its left edge. */
  covered: string[];
}

/**
 * Reads the shell's geometry at the current width once the layout has settled. One round trip per width keeps the sweeps short.
 * Settled means: the shell has taken the phone breakpoint's answer for this width, and the sidebar has no transition left (the
 * drawer slides out when the window crosses into phone size). On a loaded host the resize can land a frame or more after the
 * call, so it is checked again each pair of frames, for at most a second or so.
 */
const measure = (page: Page): Promise<Geometry> => page.evaluate(async () => {
  const frames = (): Promise<void> => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(() => done())));
  const phoneNow = matchMedia("(max-width: 639px)");
  for (let tries = 0; tries < 30; tries++) {
    await frames();
    const shell = document.querySelector(".sh-root")!;
    const moving = shell.querySelector(".sh-sidebar")?.getAnimations() ?? [];
    if (!moving.length && shell.hasAttribute("data-phone") === phoneNow.matches) break;
    await Promise.all(moving.map((animation) => animation.finished.catch(() => undefined)));
  }
  const root = document.querySelector<HTMLElement>(".sh-root")!;
  const side = root.querySelector<HTMLElement>(".sh-sidebar")!;
  const main = root.querySelector<HTMLElement>(".sh-main")!;
  const box = (el: Element): DOMRect => el.getBoundingClientRect();
  const sideBox = box(side), mainBox = box(main);
  const sideVisible = getComputedStyle(side).visibility === "visible" && sideBox.width > 0 && sideBox.right > 0;
  const state = root.hasAttribute("data-phone") ? "phone" : root.hasAttribute("data-sidebar-closed") ? "closed" : "open";
  const rem = Number.parseFloat(getComputedStyle(document.documentElement).fontSize);
  const token = (name: string): number => Number.parseFloat(getComputedStyle(root).getPropertyValue(name)) * rem;
  const open = root.querySelector<HTMLElement>(".sh-sidebar-open");
  const openRight = open && open.getClientRects().length ? box(open).right : 0;
  const pill = [...main.querySelectorAll<HTMLElement>(".ui-window-pill")].find((el) => el.getClientRects().length);
  // The page may draw from the main column's left edge, and never under a docked sidebar.
  const floor = Math.max(mainBox.left, state === "open" && sideVisible ? sideBox.right : 0);
  const covered: string[] = [];
  const walker = document.createTreeWalker(main, NodeFilter.SHOW_TEXT);
  for (let node = walker.nextNode(); node; node = walker.nextNode()) {
    const text = node.textContent?.trim();
    const parent = node.parentElement;
    if (!text || !parent || getComputedStyle(parent).visibility !== "visible") continue;
    const range = document.createRange();
    range.selectNodeContents(node);
    for (const rect of range.getClientRects()) {
      // Only what is on screen: a scrolled-away or zero-size run is not drawn.
      if (rect.width < 1 || rect.height < 1 || rect.right <= 0 || rect.bottom <= 0 || rect.top >= innerHeight || rect.left >= innerWidth) continue;
      if (rect.left < floor - 0.5) covered.push(`${text.slice(0, 24)}@${Math.round(rect.left)}`);
    }
  }
  return {
    width: innerWidth, state,
    sidebar: { left: sideBox.left, right: sideBox.right, width: sideBox.width, visible: sideVisible },
    main: { left: mainBox.left, right: mainBox.right },
    min: token("--sh-sidebar-min"), max: token("--sh-sidebar-max"),
    openRight, pillLeft: pill ? box(pill).left : Number.POSITIVE_INFINITY, covered,
  };
});

/** Checks that `g` is one of the shell's defined states and that no text is under the sidebar. `wantOpen` is the desktop toggle. */
function expectDefined(g: Geometry, wantOpen: boolean, how: string): void {
  const at = `${how} at ${g.width} px`;
  if (g.width < PHONE_BELOW) {
    expect(g.state, `${at}: a phone`).toBe("phone");
    expect(g.sidebar.visible, `${at}: the drawer is closed`).toBe(false);
    expect(g.main.left, `${at}: the page fills the window`).toBeCloseTo(0, 0);
  } else if (wantOpen) {
    expect(g.state, `${at}: the sidebar is open`).toBe("open");
    expect(g.sidebar.visible, `${at}: the sidebar is drawn`).toBe(true);
    expect(g.sidebar.left, `${at}: the sidebar starts at the window's edge`).toBeCloseTo(0, 0);
    expect(g.sidebar.width, `${at}: the sidebar is at least its min token`).toBeGreaterThanOrEqual(Math.min(g.min, g.width / 2) - 0.5);
    expect(g.sidebar.width, `${at}: the sidebar is at most its max token and half the window`).toBeLessThanOrEqual(Math.min(g.max, g.width / 2) + 0.5);
    expect(g.main.left, `${at}: the page starts at the sidebar's edge`).toBeCloseTo(g.sidebar.right, 0);
  } else {
    expect(g.state, `${at}: the sidebar is closed`).toBe("closed");
    expect(g.sidebar.visible, `${at}: nothing of the sidebar is drawn`).toBe(false);
    expect(g.main.left, `${at}: the page starts at the window's edge`).toBeCloseTo(0, 0);
    expect(g.pillLeft, `${at}: the first title clears the open button`).toBeGreaterThanOrEqual(g.openRight);
  }
  expect(g.main.right, `${at}: the page reaches the window's right edge`).toBeCloseTo(g.width, 0);
  expect(g.covered, `${at}: no text starts under the sidebar or left of the page`).toEqual([]);
}

/** Opens Screen sharing (the owner's page) at `width`, with or without a saved sidebar width. */
async function open(page: Page, width: number, saved: boolean): Promise<void> {
  await page.setViewportSize({ width, height: 800 });
  // Through a blank page: the same address with a fragment again would be a same-document navigation, not a load.
  await page.goto("about:blank");
  // The shell's own locator is the readiness check, so the load does not wait for every chunk behind the test latency proxy.
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink#/app-windows`, { waitUntil: "commit" });
  await expect(page.locator(".sh-root .sh-column > .ui-window").first()).toBeVisible({ timeout: 20_000 });
  await expect.poll(() => page.evaluate(() => localStorage.getItem("tracer.shell.sidebar-width"))).toBe(saved ? SAVED_WIDTH : null);
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** Toggles the desktop sidebar with its own button and waits until it took. */
async function toggle(page: Page, toOpen: boolean): Promise<void> {
  const button = page.locator(toOpen ? ".sh-sidebar-open" : ".sh-sidebar-close").filter({ visible: true }).first();
  await button.click({ timeout: 5_000 });
  await expect.poll(() => page.evaluate(() => document.querySelector(".sh-root")!.hasAttribute("data-sidebar-closed"))).toBe(!toOpen);
}

/** Runs every case in `page`'s browser and saves a picture at the width the owner saw it, for the issue. */
async function sweep(page: Page, engine: string): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  for (const saved of [true, false]) {
    await page.goto("/health");
    // Only the width key changes: the rest of local storage holds the test double's sign-in.
    await page.evaluate((value) => {
      if (value) localStorage.setItem("tracer.shell.sidebar-width", value);
      else localStorage.removeItem("tracer.shell.sidebar-width");
    }, saved ? SAVED_WIDTH : null);
    const how = saved ? "a saved width" : "the standard width";

    // A fresh load: the sidebar's column is right from the first layout, not only after a resize.
    for (const width of saved ? LOADED : LOADED_STANDARD) {
      await open(page, width, saved);
      expectDefined(await measure(page), true, `${engine}, loaded with ${how}`);
      if (saved && width === 900) await page.screenshot({ path: tracerEvidencePath("jnarrow", `after-${engine}-900-loaded.png`) });
    }

    // Live resize, down and up, with the sidebar open, then closed. The load at 1100 is the starting point. Only with a saved
    // width: the standard width writes no column of its own, so its loads above cover it.
    if (!saved) continue;
    await open(page, 1100, saved);
    for (const sidebarOpen of [true, false]) {
      if (!sidebarOpen) await toggle(page, false);
      for (const [phase, widths] of [["down", [...WIDTHS].reverse()], ["up", WIDTHS]] as const) {
        for (const width of widths) {
          await page.setViewportSize({ width, height: 800 });
          // Leaving the phone size opens the sidebar again (`narrow` in shell/index.ts), so a closed sweep is open on the way up.
          expectDefined(await measure(page), sidebarOpen || phase === "up", `${engine}, resized live ${phase} with ${how}, sidebar ${sidebarOpen ? "open" : "closed"}`);
        }
      }
    }
  }
}

test.describe.configure({ timeout: 600_000 });

test("Chromium: every width from 600 to 1100 px is a defined shell state, loaded and resized live", async ({ page }) => {
  await sweep(page, "chromium");
});

/**
 * A WebKit started elsewhere, for hosts that cannot run it (the Linux build hosts lack its libraries): the `ws://` address of a
 * `playwright run-server` of the same Playwright version, for example on a Mac. The remote browser opens this run's address as
 * is (`localhost` and `TRACER_TEST_PORT`), so that host must forward the port back here, for example with `ssh -R`. Playwright's
 * own loopback tunnel is not used: WebKit on macOS sends `localhost` past it.
 */
const webkitEndpoint = process.env.TRACER_WEBKIT_ENDPOINT;

test("WebKit: every width from 600 to 1100 px is a defined shell state, loaded and resized live", async () => {
  let browser: Browser;
  try {
    browser = webkitEndpoint ? await webkit.connect(webkitEndpoint) : await webkit.launch();
  } catch (error) { test.skip(true, `WebKit cannot start on this host: ${String(error).split("\n")[0]}`); return; }
  try {
    const context = await browser.newContext({ viewport: { width: 1100, height: 800 }, baseURL: test.info().project.use.baseURL ?? "http://localhost:4621" });
    await sweep(await context.newPage(), "webkit");
  } finally { await browser.close(); }
});
