// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Three edges of the shared shell that a measured detail pass found off (#580 comment 132910, items 12, 11 and 7; fixed on #691):
 * - the phone's sidebar is the sidebar's own tone, fully opaque: no page shows through it (D488). Since the slide-over (D487) it lies
 *   under the page on every look, so no look blurs it, and the gradient and shader looks fill it with their opaque base colour: their
 *   see-through tint let the wallpaper show beside the page card (kayg, 2026-12-11, #691: "wtf is this gap?");
 * - no window passes the edge of its column or of the screen: a terminal beside a page ended at x 1441 in a 1440 px window,
 *   because the seam between columns took a pixel the window did not give back;
 * - a list row that wraps keeps the space above and below that its one-line form has: a rule sentence that wrapped on a phone
 *   kept 8 px against 17.25 px for one line.
 * Each check reads the built page, so a later change to the shared rows, the strip or the drawer is caught on any page.
 */
import { expect, test, type Browser, type Page } from "playwright/test";

/** A page in a context sized `width` x `height`, with touch when it is phone-sized. */
async function pageFor(browser: Browser, width: number, height: number): Promise<Page> {
  const phone = width < 640;
  const context = await browser.newContext({ viewport: { width, height }, ...(phone ? { hasTouch: true, isMobile: true } : {}) });
  return context.newPage();
}

/** Opens the product shell on `hash` over a fresh test double, optionally with access rules seeded, and waits for its first window. */
async function open(page: Page, hash: string, grants?: { id: string; from: string; to: string; both?: boolean }[]): Promise<void> {
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  if (grants) await page.request.post("/__mock/mesh", { data: { grants, rules: true } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 90_000 });
}

/** Picks a background look in Settings, Themes. */
async function pickBackground(page: Page, look: "Solid" | "Gradient"): Promise<void> {
  await page.evaluate(() => { location.hash = "#/settings/themes"; });
  const tabs = page.getByRole("tablist", { name: "Background", exact: true });
  await tabs.getByRole("tab", { name: look, exact: true }).click();
  if (look === "Solid") await expect(page.locator("[data-shader-bg]")).toHaveCount(0);
  else {
    await page.locator(".cl-bg-swatch:visible").first().click();
    await expect(page.locator("[data-shader-bg]")).toHaveCount(1);
  }
}

/** The sidebar's fill alpha and backdrop filter, once the slide-over is open and the page has come to rest beside it. */
async function drawer(page: Page): Promise<{ alpha: number; blur: string }> {
  await page.locator(".sh-dock").getByRole("button", { name: /^Show sidebar/ }).click({ timeout: 10_000 });
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toBeAttached();
  await expect.poll(() => page.evaluate(() => document.getAnimations().filter((animation) => animation.playState === "running").length)).toBe(0);
  return page.evaluate(() => {
    const style = getComputedStyle(document.querySelector(".sh-root .sh-sidebar")!);
    // A computed colour ends in "/ a)" only when it is not opaque.
    const alpha = /\/\s*([\d.]+)\s*\)$/.exec(style.backgroundColor)?.[1];
    return { alpha: alpha === undefined ? (style.backgroundColor === "transparent" ? 0 : 1) : Number(alpha), blur: style.backdropFilter || "none" };
  });
}

// The slide-over (D487, kayg 2026-12-09) puts the sidebar UNDER the page, not over it: no page can show through, so no look blurs it.
// Solid is the sidebar's own opaque tone (D488). On Gradient the look's see-through tint let the still wallpaper show beside the page
// card's moving copy of it, a band that read as a gap (kayg, 2026-12-11, #691), so there it is opaque too: the look's base colour.
test("the phone's sidebar is opaque with no glass on Solid and on Gradient: it lies under the page", async ({ browser }) => {
  const page = await pageFor(browser, 393, 852);
  await open(page, "#/settings/themes");
  await pickBackground(page, "Solid");
  expect(await drawer(page), "Solid: an opaque sidebar and no blur (D488)").toEqual({ alpha: 1, blur: "none" });

  await open(page, "#/settings/themes");
  await pickBackground(page, "Gradient");
  expect(await drawer(page), "Gradient: also opaque, with no blur").toEqual({ alpha: 1, blur: "none" });
  await page.context().close();
});

/** Every visible window against its column and the screen, and whether the strip holds more than it shows. */
function windowEdges(): { over: string[]; scrolls: boolean } {
  const strip = document.querySelector<HTMLElement>(".sh-window-strip");
  const track = document.querySelector<HTMLElement>(".sh-window-track");
  const scrolls = !!strip && !!track && track.getBoundingClientRect().width > strip.getBoundingClientRect().width + 0.5;
  const over: string[] = [];
  for (const win of document.querySelectorAll<HTMLElement>(".sh-root .sh-column > .ui-window")) {
    if (!win.getClientRects().length || win.matches("[data-maximised], [data-flying]")) continue;
    const r = win.getBoundingClientRect(), c = win.parentElement!.getBoundingClientRect();
    const name = win.querySelector(".ui-window-title, .sh-h1")?.textContent?.trim() ?? "window";
    if (r.left < c.left - 0.5 || r.right > c.right + 0.5) over.push(`${name}: x ${r.left.toFixed(2)} to ${r.right.toFixed(2)} in its column ${c.left.toFixed(2)} to ${c.right.toFixed(2)}`);
    // A strip that holds more than it shows scrolls its last columns into view; only a strip that fits must keep to the screen.
    if (!scrolls && (r.left < -0.5 || r.right > innerWidth + 0.5)) over.push(`${name}: x ${r.left.toFixed(2)} to ${r.right.toFixed(2)} in a ${innerWidth} px window`);
  }
  return { over, scrolls };
}

for (const [width, height] of [[1440, 900], [1024, 768], [390, 844]] as const) {
  test(`no window passes its column or the screen at ${width}: a terminal beside a page, and two plain windows`, async ({ browser }) => {
    const page = await pageFor(browser, width, height);
    // A terminal opened from the Console list sits beside it (a phone shows one at a time).
    await open(page, "#/console");
    await page.locator(".sh-root .ui-window:visible").getByText("shellDetached", { exact: true }).first().click();
    await expect(page.locator(".sh-root .sh-column > .ui-window[data-interactive]:visible")).toHaveCount(1, { timeout: 30_000 });
    await expect.poll(() => page.evaluate(windowEdges), { timeout: 5000 }).toEqual({ over: [], scrolls: false });
    // Two plain windows: Secrets and the vault it opens beside itself.
    await open(page, "#/secrets");
    await page.locator(".sh-root .ui-window:visible").getByText("Personal", { exact: true }).first().click();
    await expect.poll(async () => (await page.evaluate(windowEdges)).over, { timeout: 5000 }).toEqual([]);
    await page.context().close();
  });
}

/** For every rule row on screen: its height, the space above and below its sentence, and the one-line gap the row is built on. */
function ruleRows(): { height: number; above: number; below: number; oneLineGap: number }[] {
  const probe = document.createElement("div");
  probe.style.cssText = "position: absolute; visibility: hidden; height: var(--sh-row-two)";
  document.querySelector(".sh-root")!.append(probe);
  const rowTwo = probe.getBoundingClientRect().height;
  probe.remove();
  return [...document.querySelectorAll<HTMLElement>(".ui-grouped-leaf:has(.sh-rule-sentence)")].filter((n) => n.getClientRects().length).map((leaf) => {
    const sentence = leaf.querySelector<HTMLElement>(".sh-rule-sentence")!;
    const r = leaf.getBoundingClientRect(), s = sentence.getBoundingClientRect();
    return { height: r.height, above: s.top - r.top, below: r.bottom - s.bottom, oneLineGap: (rowTwo - Number.parseFloat(getComputedStyle(sentence).lineHeight)) / 2 };
  });
}

/** Three rules whose sentences wrap on a phone and fit one line on a desktop. */
const GRANTS = [{ id: "g1", from: "build-01", to: "nix-cache" }, { id: "g2", from: "studio-mac", to: "nix-cache", both: true }, { id: "g3", from: "tag:ci", to: "studio-mac" }];

for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  test(`a rule row keeps its one-line space above and below when it wraps, on the ${label}`, async ({ browser }) => {
    const page = await pageFor(browser, width, height);
    await open(page, "#/mesh/access-rules", GRANTS);
    await expect(page.locator(".sh-content .sh-rule-sentence").first()).toBeVisible({ timeout: 15_000 });
    const rows = await page.evaluate(ruleRows);
    expect(rows.length).toBeGreaterThanOrEqual(3);
    for (const row of rows) {
      expect(row.above, `space above (row ${row.height.toFixed(2)} px)`).toBeGreaterThanOrEqual(row.oneLineGap - 0.75);
      expect(row.below, `space below (row ${row.height.toFixed(2)} px)`).toBeGreaterThanOrEqual(row.oneLineGap - 0.75);
    }
    await page.context().close();
  });
}
