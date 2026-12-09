// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Holds every Settings page to D427: the first thing on a page stands on the content edge, so all pages line up under the heading.
 *
 * A Settings page wraps its groups one to four levels deep (the page's nest, its pane, a panel, a section), and some pages have no
 * titled group at all (Connection, Admin Window, Version). `shell-parity.spec.ts` checks the pages of the other sections; this spec
 * measures the Settings routes at a desktop width and at an iPhone width (#803).
 *
 * What is measured is where the first painted block starts, not a margin: the walk goes down the first visible child of the content
 * through the wrappers a page puts its groups in, and stops at the first heading, card, toolbar or note. That block's top is compared
 * with the content edge (the content's top plus its padding), which is where D427 puts the first group.
 */
import { expect, test, type Browser, type Page } from "playwright/test";

/**
 * The Settings routes a person can open, as the part after `#/settings/`. The Layout page is not here: #803 removes it. The people
 * page is not here either: it has no page of its own in the test double.
 */
const PAGES = [
  "themes", "shortcuts", "terminal/hosts", "terminal/display", "you/profile", "you/passkeys", "you/admin-window", "you/recovery",
  "you/apps", "you/browser-extension", "machines/app-windows", "developer", "this-device", "connection", "about", "about/licences", "access",
] as const;
/** The Tab bar page exists only on a touch device, so it is measured on the phone alone. */
const PHONE_ONLY = ["tab-bar"] as const;
/** Where D427 puts the first group, in pixels below the content edge. */
const D427_OFFSET = 0;
/** Half a pixel: the tolerance for sub-pixel layout. */
const HALF = 0.5;

/** The measure of one page: where its first block starts and what that block is. */
interface FirstBlock {
  /** The page's heading, to name the page in a failure. */
  heading: string | null;
  /** Pixels from the content edge to the top of the first block. */
  offset: number;
  /** Pixels from the window's top to the content edge: the same on every page when the pages line up. */
  edge: number;
  /** The wrappers and the block the walk went through, for the failure message. */
  chain: string[];
}

/** Opens one Settings page in the shell and waits until it and its fonts are drawn. */
async function openPage(page: Page, path: string): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink&bg=none#/settings/${path}`);
  await expect(page.locator(".sh-root .ui-window:visible").first()).toBeVisible({ timeout: 20_000 });
  // The page's body loads in its own chunk: wait until something is drawn in the content and its loading line has gone before measuring.
  await page.waitForFunction(() => {
    const content = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-content")].find((el) => el.getClientRects().length);
    const loading = [...document.querySelectorAll(".sh-root .sh-content [role='status']")].some((el) => el.getClientRects().length && /^Loading [^.]*…$/.test(el.textContent ?? ""));
    return !loading && [...(content?.children ?? [])].some((child) => child.getClientRects().length > 0);
  });
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** Reads where the visible content's first block starts. */
const firstBlock = (page: Page): Promise<FirstBlock> => page.evaluate(() => {
  const shown = (element: Element): boolean => element.getClientRects().length > 0;
  const content = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-content")].find(shown)!;
  const edge = content.getBoundingClientRect().top + parseFloat(getComputedStyle(content).paddingTop);
  const wrapper = ".cl-settings-nest, .ui-settings-pane, .ui-sp, .sh-group, .ui-grouped-section, .ui-grouped-list, section";
  let node: HTMLElement = content;
  const chain: string[] = [];
  for (;;) {
    const next = ([...node.children] as HTMLElement[]).find(shown);
    if (!next) break;
    node = next;
    chain.push(`${node.tagName.toLowerCase()}.${node.className}`);
    if (!node.matches(wrapper)) break;
  }
  const window = content.closest<HTMLElement>(".ui-window")!.getBoundingClientRect();
  return {
    heading: [...document.querySelectorAll(".sh-root .sh-h1")].find(shown)?.textContent ?? null,
    offset: node.getBoundingClientRect().top - edge,
    edge: edge - window.top,
    chain,
  };
});

/** Measures every page in `paths` and holds each to D427, and all of them to one edge. */
async function holdPages(page: Page, paths: readonly string[], where: string): Promise<void> {
  const edges = new Set<number>();
  for (const path of paths) {
    await openPage(page, path);
    const block = await firstBlock(page);
    expect.soft(Math.abs(block.offset - D427_OFFSET), `${where}: #/settings/${path} (${block.heading}) starts ${block.offset.toFixed(1)} px below the content edge, D427 says ${D427_OFFSET}; walk: ${block.chain.join(" > ")}`).toBeLessThanOrEqual(HALF);
    edges.add(Math.round(block.edge));
  }
  expect(edges.size, `${where}: every page's content edge is at one height under its heading (saw ${[...edges].join(", ")})`).toBe(1);
}

/** A phone-sized touch page, as an iPhone's Safari draws it. */
async function phone(browser: Browser): Promise<Page> {
  const context = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
  const page = await context.newPage();
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  return page;
}

test("every Settings page starts at the content edge at 1440 px (D427)", async ({ page }) => {
  // Seventeen routes, each opened fresh and drawn before it is measured: more than the default 90 s on a loaded gate host.
  test.setTimeout(240_000);
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await holdPages(page, PAGES, "1440 px");
});

test("every Settings page starts at the content edge at iPhone size (D427)", async ({ browser }) => {
  test.setTimeout(240_000);
  const page = await phone(browser);
  try {
    await holdPages(page, [...PAGES, ...PHONE_ONLY], "390 px");
  } finally {
    await page.context().close();
  }
});
