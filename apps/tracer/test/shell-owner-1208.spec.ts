// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The owner's review of production on 2026-12-08 (#691, J691a), held in the product shell over the test double, on a phone-sized
 * touch viewport and on a desktop one. Each test quotes what the owner said.
 *
 * - The person's accent is the one accent everywhere: the ring around the chosen swatch, and `--accent` inside a window, a floating
 *   card and the page, are the same colour.
 * - The accent card has the same space above its first row and below its last.
 * - A switch row's switch is beside its words, never under its help.
 * - A window's title pill hugs its words, also after a heading stood in its place.
 * - The closed sidebar's "Show sidebar" button is never drawn over a window's title pill.
 * - On a phone, an open select list stays clear of the floating page bar and tab bar.
 */
import { expect, test, type Browser, type Page } from "playwright/test";

// A loaded build host can take most of a minute to boot the shell; these are functional checks, not a timing gate.
test.setTimeout(180_000);

/** Opens the product shell at `width` x `height` on the page of `hash` and waits until its body has loaded. */
async function open(page: Page, width: number, height: number, hash: string): Promise<void> {
  await page.setViewportSize({ width, height });
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=ink${hash}`);
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 90_000 });
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** A page in a context with touch on a phone, or a plain one on a desktop. */
async function pageFor(browser: Browser, label: "phone" | "desktop"): Promise<Page> {
  const context = await browser.newContext(label === "phone" ? { hasTouch: true, isMobile: browser.browserType().name() === "chromium" } : {});
  return context.newPage();
}

for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  // Owner, 2026-12-08: "changing the round circle (selection circle) to the accent colour selected! make sure accent colour is the same throughout!"
  test(`the chosen accent is the ring's colour and every surface's accent, on the ${label}`, async ({ browser }) => {
    const page = await pageFor(browser, label);
    await open(page, width, height, "#/settings/themes");
    const picker = page.locator(".ui-accent").first();
    await picker.scrollIntoViewIfNeeded();
    await picker.getByRole("button", { name: "Amber" }).click();
    const seen = await page.evaluate(() => {
      const colourIn = (host: Element): string => { const probe = document.createElement("span"); probe.style.color = "var(--accent)"; host.append(probe); const c = getComputedStyle(probe).color; probe.remove(); return c; };
      const pressed = document.querySelector<HTMLElement>(".ui-accent [aria-pressed='true']")!;
      const windowHost = pressed.closest(".ui-window")!;
      return { ring: getComputedStyle(pressed).borderTopColor, inWindow: colourIn(windowHost), inBody: colourIn(document.body), user: getComputedStyle(document.documentElement).getPropertyValue("--accent-user").trim() };
    });
    expect(seen.user, "the person's accent is on the root").not.toBe("");
    expect(seen.ring).toBe(seen.inWindow);
    expect(seen.inBody).toBe(seen.inWindow);
    // Back to the theme's own: the root no longer carries a colour of the person's.
    await picker.getByRole("button", { name: "From theme" }).click();
    await expect.poll(() => page.evaluate(() => document.documentElement.hasAttribute("data-accent-user"))).toBe(false);
  });

  // Owner, 2026-12-08: "why is the vertical spacing inconsistent here?" (the accent card's swatch row and its Custom row).
  test(`the accent card has equal space above its first row and below its last, on the ${label}`, async ({ browser }) => {
    const page = await pageFor(browser, label);
    await open(page, width, height, "#/settings/themes");
    const gaps = await page.evaluate(() => {
      const fieldset = document.querySelector<HTMLElement>(".ui-accent")!;
      const card = fieldset.parentElement!.getBoundingClientRect();
      const items = [...fieldset.querySelectorAll<HTMLElement>(".ui-accent-options > *")].map((e) => e.getBoundingClientRect());
      const custom = fieldset.querySelector<HTMLElement>(".ui-accent-custom")!;
      return { top: Math.min(...items.map((r) => r.top)) - card.top, bottom: card.bottom - Math.max(...items.map((r) => r.bottom)), heights: [...new Set(items.map((r) => Math.round(r.height)))], customOutline: getComputedStyle(custom).borderTopColor };
    });
    expect(Math.abs(gaps.top - gaps.bottom), `top ${gaps.top} px, bottom ${gaps.bottom} px`).toBeLessThanOrEqual(1);
    expect(gaps.heights, "every pill and swatch is one height").toHaveLength(1);
    expect(gaps.customOutline, "Custom is a pill with an outline, as From theme is").not.toBe("rgba(0, 0, 0, 0)");
  });

  // Owner, 2026-12-08: "look at how row descriptions look when on a narrower layout" (the switch under its help in the Shader card).
  test(`a switch row keeps its switch beside its words, on the ${label}`, async ({ browser }) => {
    const page = await pageFor(browser, label);
    await open(page, width, height, "#/settings/themes");
    await page.getByRole("tab", { name: "Shader" }).first().click();
    const row = page.locator("[data-setting='bg-power-only']").first();
    // Scrolled by script: the shader tiles above it keep drawing, so waiting for the page to be still would wait for ever.
    await row.evaluate((r) => r.scrollIntoView({ block: "center" }));
    const box = await row.evaluate((r) => {
      const of = (s: string) => r.querySelector<HTMLElement>(s)!.getBoundingClientRect();
      const title = of(".ui-setting-title"), explain = of(".ui-setting-explain"), control = of(".ui-setting-control");
      return { titleLeft: title.left, titleTop: title.top, explainBottom: explain.bottom, controlLeft: control.left, controlTop: control.top, controlBottom: control.bottom, explainRight: explain.right };
    });
    expect(box.controlTop, "the switch starts above the help's end, not under it").toBeLessThan(box.explainBottom);
    expect(box.controlLeft, "the switch is on the right of the words").toBeGreaterThan(box.titleLeft + 100);
  });
}

// Owner, 2026-12-08: "why is the docs pill so large when docs itself is so little? is the pill not set to contain (with ofc padding?)".
test("the title pill hugs its words, also after a heading stood in its place", async ({ browser }) => {
  const page = await pageFor(browser, "desktop");
  await open(page, 1440, 900, "#/docs");
  const fit = (): Promise<number> => page.evaluate(() => {
    const pill = [...document.querySelectorAll<HTMLElement>(".sh-column > .ui-window .ui-window-pill")].find((e) => e.getClientRects().length)!;
    return pill.getBoundingClientRect().width - pill.querySelector(".ui-window-caption")!.getBoundingClientRect().width;
  });
  const before = await fit();
  expect(before, "pill padding and outline only").toBeLessThan(32);
  await page.evaluate(async () => {
    const scroller = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-content")].find((e) => e.getClientRects().length)!;
    scroller.scrollTo({ top: 1200 });
    await new Promise((done) => setTimeout(done, 400));
    scroller.scrollTo({ top: 0 });
    await new Promise((done) => setTimeout(done, 400));
  });
  expect(await fit()).toBeCloseTo(before, 0);
});

// Owner, 2026-12-08: "also look at this overlap" (the Show sidebar button drawn over the pill of Console and of You > Browser Extension).
for (const hash of ["#/console", "#/docs", "#/settings/you/browser-extension"]) {
  test(`the closed sidebar's button is never over the title pill of ${hash}, also maximised`, async ({ browser }) => {
    const page = await pageFor(browser, "desktop");
    await open(page, 1440, 900, hash);
    await page.getByRole("button", { name: "Hide sidebar" }).first().click();
    const clear = (): Promise<{ overlap: number }> => page.evaluate(() => {
      const button = document.querySelector<HTMLElement>(".sh-sidebar-open")!.getBoundingClientRect();
      const pills = [...document.querySelectorAll<HTMLElement>(".sh-root .ui-window .ui-window-pill")].filter((e) => e.getClientRects().length).map((e) => e.getBoundingClientRect());
      const overlap = Math.max(0, ...pills.map((p) => Math.min(p.right, button.right) - Math.max(p.left, button.left) > 0 && Math.min(p.bottom, button.bottom) - Math.max(p.top, button.top) > 0 ? Math.min(p.right, button.right) - Math.max(p.left, button.left) : 0));
      return { overlap };
    });
    await expect.poll(async () => (await clear()).overlap).toBe(0);
    await page.locator(".sh-column > .ui-window:visible [data-action='maximise']").first().click();
    await expect.poll(async () => (await clear()).overlap).toBe(0);
  });
}

// J1959 on #691, 2026-12-08: the open Terminal font list ran under the floating window bar and the dock.
test("on a phone an open select list stays clear of the floating bars", async ({ browser }) => {
  const page = await pageFor(browser, "phone");
  await open(page, 393, 852, "#/settings/themes");
  const trigger = page.getByRole("button", { name: /^Terminal:/ }).first();
  // Scrolled by script, as above: the page's shader tiles keep drawing, so waiting for a still page would wait for ever.
  await trigger.evaluate((e) => e.scrollIntoView({ block: "center" }));
  await trigger.click();
  const list = page.locator(".ui-select-list").first();
  await expect(list).toBeVisible();
  const hits = await page.evaluate(() => {
    const menu = document.querySelector<HTMLElement>(".ui-select-list")!.getBoundingClientRect();
    return [...document.querySelectorAll<HTMLElement>("[data-keep-clear]")].map((e) => e.getBoundingClientRect()).filter((b) => b.height && b.width && b.top < menu.bottom && b.bottom > menu.top && b.left < menu.right && b.right > menu.left).length;
  });
  expect(hits, "bars the open list runs under").toBe(0);
  // It is not squeezed into the sliver above the bars: with too little room below its field it opens above it, showing several rows.
  const shown = await list.evaluate((menu) => menu.getBoundingClientRect().height);
  expect(shown, "the open list's height").toBeGreaterThanOrEqual(200);
});

// Owner, 2026-12-08 (Settings > Developer on a phone): the gaps between Developer, Meters and Network were about three times the rhythm's.
// The page rhythm (design-foundations 3.4): from the end of one group to the first pixel of the next is one group gap, on every Settings page.
for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  for (const hash of ["#/settings/developer", "#/settings/layout", "#/settings/connection", "#/settings/this-device"]) {
    test(`groups on ${hash} are one group gap apart, on the ${label}`, async ({ browser }) => {
      const page = await pageFor(browser, label);
      await open(page, width, height, hash);
      const found = await page.evaluate(() => {
        const body = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-content")].find((e) => e.getClientRects().length)!;
        const probe = document.createElement("div");
        probe.style.height = "var(--sh-gap-group)";
        body.append(probe);
        const want = probe.getBoundingClientRect().height;
        probe.remove();
        const blocks = [...body.children].filter((e) => e.getClientRects().length && e.getBoundingClientRect().height > 0);
        const gaps = blocks.slice(1).map((block, i) => Math.round((block.getBoundingClientRect().top + Number.parseFloat(getComputedStyle(block.firstElementChild ?? block).marginTop) - blocks[i]!.getBoundingClientRect().bottom) * 2) / 2);
        return { want, gaps };
      });
      for (const gap of found.gaps) expect(Math.abs(gap - found.want), `gaps ${found.gaps.join(", ")} px, wanted ${found.want}`).toBeLessThanOrEqual(0.5);
    });
  }
}
