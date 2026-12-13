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
 * - The first block stands one lead gap under the page title.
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
    // The accent card mounts after the page's first paint: wait for it before reading its box.
    await expect(page.locator(".ui-accent").first()).toBeAttached({ timeout: 30_000 });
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

// REVIEW-TA2 on #691: scrolled so the first column shows only a sliver, the next column also starts under the button, so it makes room too.
test("every column under the closed sidebar's button makes room for it, also when one shows only a sliver", async ({ browser }) => {
  const page = await pageFor(browser, "desktop");
  await open(page, 1000, 800, "#/secrets");
  await page.locator(".sh-root .ui-window:visible").getByText("Personal", { exact: true }).first().click();
  await page.locator(".sh-root .ui-window:visible").getByText("Mail", { exact: true }).first().click();
  // Two more windows split off to the right, so the row scrolls far enough to leave a sliver of a column at its left edge.
  // The header actions show on hover, so the button is pressed from the page. Each press adds a column after the first window.
  for (let more = 0; more < 3; more += 1) {
    const columns = await page.locator(".sh-window-track > .sh-column").count();
    await page.evaluate(() => document.querySelector<HTMLElement>(".sh-window-track .ui-window [data-action='split-right']")!.click());
    await expect(page.locator(".sh-window-track > .sh-column")).toHaveCount(columns + 1, { timeout: 10_000 });
  }
  await page.getByRole("button", { name: "Hide sidebar" }).first().click();
  await expect.poll(() => page.evaluate(() => { const s = document.querySelector<HTMLElement>(".sh-window-strip")!; return s.scrollWidth > s.clientWidth + 1; }), { message: "the row scrolls" }).toBe(true);
  // Leave 4 px of the first column on screen: the second starts a gap later, inside the button's reach. The row settles on a
  // column's edge once a scroll ends, so a sliver is a passing state (a swipe, a wheel): the marks are read on the scroll's own
  // frame, before it settles.
  const seen = await page.evaluate(async () => {
    const strip = document.querySelector<HTMLElement>(".sh-window-strip")!;
    // The first column that the row can scroll to leave 4 px of, with a column after it: the row's end can stop a scroll short.
    const all = [...strip.querySelectorAll<HTMLElement>(".sh-window-track > .sh-column")];
    const room = strip.scrollWidth - strip.clientWidth;
    const target = all.slice(0, -1).map((c) => c.getBoundingClientRect().right - strip.getBoundingClientRect().left + strip.scrollLeft - 4).find((left) => left > 0 && left <= room);
    if (target === undefined) return { under: 0, unmarkedUnder: 0, sliver: -1, room };
    // A scroll that changes nothing fires no event: wait at most a second for it.
    const scrolled = new Promise((done) => { strip.addEventListener("scroll", done, { once: true }); setTimeout(done, 1000); });
    strip.scrollLeft = target;
    await scrolled;
    await new Promise((done) => requestAnimationFrame(done));
    const box = strip.getBoundingClientRect();
    const button = document.querySelector<HTMLElement>(".sh-sidebar-open")!.getBoundingClientRect();
    const columns = [...document.querySelectorAll<HTMLElement>(".sh-window-track > .sh-column")].map((c) => ({ box: c.getBoundingClientRect(), first: c.hasAttribute("data-first") }));
    const under = columns.filter((c) => c.box.right > box.left && c.box.left < button.right);
    return { under: under.length, unmarkedUnder: under.filter((c) => !c.first).length, sliver: Math.round((under[0]?.box.right ?? 0) - box.left), room };
  });
  expect(seen.under, `the sliver and the next column are both under the button (${JSON.stringify(seen)})`).toBeGreaterThanOrEqual(2);
  expect(seen.unmarkedUnder, "every column under the button makes room for it").toBe(0);
});

// REVIEW-TA2 on #691: a bar that is put away (inert, faded out, hidden) keeps its box but covers nothing, so a list makes no room for it.
test("an open select list makes no room for a bar that is put away", async ({ browser }) => {
  const page = await pageFor(browser, "phone");
  await open(page, 393, 852, "#/settings/themes");
  const trigger = page.getByRole("button", { name: /^Terminal:/ }).first();
  await trigger.evaluate((e) => e.scrollIntoView({ block: "center" }));
  const list = page.locator(".ui-select-list").first();
  const openBox = async (): Promise<number[]> => {
    await trigger.click();
    await expect(list).toBeVisible();
    // sleep: the list opens over --t-pop (at most 300 ms) and has no completion event; read it at rest
    await page.waitForTimeout(400);
    const box = await list.evaluate((menu) => { const r = menu.getBoundingClientRect(); return [r.top, r.bottom].map(Math.round); });
    await page.keyboard.press("Escape");
    await expect(list).toHaveCount(0);
    return box;
  };
  const before = await openBox();
  // Three put-away bars across the middle of the open list, each hidden a different way.
  await page.evaluate(([top, bottom]) => {
    for (const [index, hide] of ["inert", "opacity", "visibility"].entries()) {
      const bar = document.createElement("div");
      bar.setAttribute("data-keep-clear", "");
      bar.className = "ta2-bar";
      bar.style.cssText = `position:fixed;left:0;right:0;height:8px;top:${Math.round((top! + bottom!) / 2) + index * 10}px;pointer-events:none`;
      if (hide === "inert") { bar.inert = true; bar.style.opacity = "0.01"; }
      else if (hide === "opacity") bar.style.opacity = "0";
      else bar.style.visibility = "hidden";
      document.body.append(bar);
    }
  }, before);
  expect(await openBox(), "the list opens where it did with no bars").toEqual(before);
});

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
  for (const hash of ["#/settings/developer", "#/settings/connection", "#/settings/this-device"]) {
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


/** The pages whose title-to-content gap is checked: Settings pages, a container's details, and Docs, whose page draws its own title. */
const LEAD_PAGES = ["#/settings/developer", "#/settings/connection", "#/settings/this-device", "#/containers/container/web-api", "#/docs"] as const;

// The lead gap (design-foundations 3.4, --sh-gap-lead): from the page title, or from the window header when the title is hidden, to
// the first block is 16. The shell cleared the title with the older 12 (--sh-content-gap) after the rhythm tokens landed, so every
// page's first group stood 4 px closer to its title than the rhythm says (JSECRETS-SHIP, #830: title to first heading 12, token 16).
for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  for (const hash of LEAD_PAGES) {
    test(`the first block on ${hash} stands one lead gap under the title, on the ${label}`, async ({ browser }) => {
      const page = await pageFor(browser, label);
      await open(page, width, height, hash);
      // Some pages (Docs) fill their content after the window opens: measure once something in it paints.
      const measure = () => page.evaluate(() => {
        const body = [...document.querySelectorAll<HTMLElement>(".sh-root .sh-content")].find((e) => e.getClientRects().length)!;
        const probe = document.createElement("div");
        probe.style.height = "var(--sh-gap-lead)";
        body.append(probe);
        const want = probe.getBoundingClientRect().height;
        probe.remove();
        // The title when it is drawn, else the window header (the phone has no header: the screen's top stands in for it there).
        const frame = body.closest(".sh-body")!;
        const title = frame.querySelector<HTMLElement>(":scope > .sh-h1:not([hidden])");
        const shown = title && title.getClientRects().length && !frame.hasAttribute("data-quiet") ? title : undefined;
        const head = body.closest(".ui-window")?.querySelector<HTMLElement>(".ui-window-head");
        if (!shown && !(head && head.getClientRects().length)) return { want, gap: undefined, from: "none" };
        const from = shown ? shown.getBoundingClientRect().bottom : head!.getBoundingClientRect().bottom;
        // The first pixel of the page: the highest box inside the content that paints something (its own text, a fill, a border or
        // an image). A bare wrapper is skipped: in a flex column a child's top margin does not collapse into it, so the wrapper's top
        // would stay at the clear line while a heading inside sat lower.
        const paints = (e: Element): boolean => {
          const cs = getComputedStyle(e);
          return [...e.childNodes].some((n) => n.nodeType === Node.TEXT_NODE && n.textContent!.trim() !== "")
            || cs.backgroundColor !== "rgba(0, 0, 0, 0)" || cs.backgroundImage !== "none" || parseFloat(cs.borderTopWidth) > 0
            || /^(svg|img|input|canvas|video)$/i.test(e.tagName);
        };
        const tops = [...body.querySelectorAll<HTMLElement>("*")].filter((e) => e.getClientRects().length && e.getBoundingClientRect().height > 0 && getComputedStyle(e).visibility !== "hidden" && paints(e)).map((e) => e.getBoundingClientRect().top);
        return { want, gap: tops.length ? Math.round((Math.min(...tops) - from) * 2) / 2 : null, from: shown ? "title" : "header" };
      });
      await expect.poll(async () => (await measure()).gap !== null, { message: "nothing in the content paints" }).toBe(true);
      const found = await measure();
      test.skip(found.gap === undefined, "the page has neither a title nor a header to measure from at this size");
      expect(Math.abs(found.gap! - found.want), `${found.from} to the first block is ${found.gap} px, wanted ${found.want}`).toBeLessThanOrEqual(0.5);
    });
  }
}

// A hidden block between two groups does not cancel the group gap between them (JSECRETS polish, #691). The gap rule reads two
// groups as neighbours through up to two blocks hidden with the attribute; a key/value heading owns no margin of its own, so without
// that Record stood 0 px under the card above it, against one group gap (24) everywhere else. Secrets' Save and Cancel bar used to be
// that block; since #928 it ends the fields group instead, so the case puts a hidden block between the groups itself, and also
// checks the page as drawn.
for (const [label, width, height] of [["phone", 393, 852], ["desktop", 1440, 900]] as const) {
  test(`a hidden block between two groups leaves them one group gap apart, on the ${label}`, async ({ browser }) => {
    const page = await pageFor(browser, label);
    await open(page, width, height, "#/secrets/vault/personal/mail");
    const record = page.locator(".sh-root .sh-content:visible .ui-kv-group", { hasText: /^Record$/ });
    await expect(record).toBeVisible();
    const found = await record.evaluate((heading) => {
      const body = heading.closest<HTMLElement>(".sh-content")!;
      const probe = document.createElement("div");
      probe.style.height = "var(--sh-gap-group)";
      body.append(probe);
      const want = probe.getBoundingClientRect().height;
      probe.remove();
      const group = heading.closest<HTMLElement>(".ui-kv")!;
      /** Record's distance under the drawn card just above it, to the half pixel. */
      const gap = (): number => {
        const cards = [...body.querySelectorAll(".ui-row-card")].filter((card) => card.getClientRects().length && !group.contains(card));
        return Math.round((heading.getBoundingClientRect().top - cards.at(-1)!.getBoundingClientRect().bottom) * 2) / 2;
      };
      const drawn = gap();
      const hidden = document.createElement("div");
      hidden.hidden = true;
      group.before(hidden);
      const between = gap();
      hidden.remove();
      return { want, drawn, between };
    });
    expect(Math.abs(found.drawn - found.want), `Record stands ${found.drawn} px under the card above it, wanted ${found.want}`).toBeLessThanOrEqual(0.5);
    expect(Math.abs(found.between - found.want), `with a hidden block between, Record stands ${found.between} px under the card, wanted ${found.want}`).toBeLessThanOrEqual(0.5);
  });
}
