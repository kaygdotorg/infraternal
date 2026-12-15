// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Holds the product shell to the approved mockup (#691, D427). `fixtures/shell-parity.json` is what `shell-measure.ts` read
 * from the mockup; the product must give the same numbers for every part both draw. The audit then walks the wide matrix
 * of widths, pages, colour schemes and UI sizes and looks for small targets, unnamed controls and things that do not fit.
 *
 * To record the mockup again, open its build and write `measure(page)` for the widths and pages in the fixture.
 */
import { readFileSync } from "node:fs";
import { expect, test, type Page } from "playwright/test";
import { audit, measure, type Measures } from "./shell-measure";
import { tracerEvidencePath } from "./evidence-path";

/** The mockup's numbers, by width and page. */
const MOCKUP = JSON.parse(readFileSync(new URL("./fixtures/shell-parity.json", import.meta.url), "utf8")) as Record<string, Record<string, Measures>>;
/** Every width the owner named, from the smallest phone to a large display. */
const WIDTHS = [320, 360, 375, 390, 402, 430, 600, 768, 834, 1024, 1180, 1280, 1440, 1728, 1920, 2560];
/** The product's live pages that need no second account. */
const PAGES = ["#/console", "#/mesh", "#/mesh/nodes/1", "#/mesh/access-rules", "#/settings/themes", "#/settings/connection", "#/settings/developer", "#/docs"];
/** Below this width the shell is the phone's. */
const PHONE = 640;

/** Opens the shell with a mesh of four machines at one address. */
async function open(page: Page, width: number, hash: string, theme = "ink"): Promise<void> {
  await page.setViewportSize({ width, height: width < PHONE ? 844 : 900 });
  // The page before is left first: a reset ends its session, and it would sign this one out.
  await page.goto("about:blank");
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }] } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}${hash}`);
  await settle(page, hash);
}

/** Waits until the page of an address is drawn: its heading, its rows and the mesh it needs. */
async function settle(page: Page, hash: string): Promise<void> {
  await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 15_000 });
  if (hash.startsWith("#/mesh")) await expect(page.locator(".sh-root .ui-grouped-row:visible, .sh-root .ui-kv-row:visible").first()).toBeVisible();
  if (hash === "#/settings/themes") await expect(page.locator(".sh-root .ui-theme").first()).toBeVisible();
  // The Console list is drawn once from the devices and again, a moment later, with their sessions: its section is replaced
  // then, and a node read across that moment is gone (getComputedStyle of a detached node is ""). The session row is the
  // second drawing's, so nothing is read before the list is whole.
  if (hash === "#/console") await expect(page.locator(".sh-content:visible .ui-grouped-row", { hasText: "shell" }).first()).toBeVisible();
  await page.evaluate(() => document.fonts.ready.then(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done)))));
}

/** What the product's page is for a page of the mockup. The mockup opens Mesh with a node beside the list. */
const ADDRESS: Record<string, string> = { mesh: "#/mesh", themes: "#/settings/themes" };

for (const [width, pages] of Object.entries(MOCKUP)) {
  test(`the shell has the mockup's measures at ${width}`, async ({ browser }) => {
    const phone = Number(width) < PHONE;
    const context = await browser.newContext({ hasTouch: phone, isMobile: phone && browser.browserType().name() === "chromium" });
    const page = await context.newPage();
    for (const [name, want] of Object.entries(pages)) {
      await open(page, Number(width), ADDRESS[name]!);
      if (name === "mesh" && !phone) { await page.locator(".ui-grouped-row").first().click(); await expect(page.locator(".ui-kv-row").first()).toBeVisible(); }
      const got = await measure(page);
      for (const [part, sizes] of Object.entries(want)) {
        if (!got[part]) { expect.soft(part === "title mark", `${name} at ${width}: ${part} is not drawn`).toBe(true); continue; }
        for (const [key, value] of Object.entries(sizes)) {
          const have = got[part][key];
          if (typeof value === "number") expect.soft(Math.abs(Number(have) - value), `${name} at ${width}: ${part} ${key} is ${have}, the mockup has ${value}`).toBeLessThanOrEqual(0.5);
          else expect.soft(have, `${name} at ${width}: ${part} ${key}`).toBe(value);
        }
      }
    }
    await context.close();
  });
}

for (const theme of ["ink", "paper"]) for (const width of WIDTHS) {
  test(`every page fits and every target is reachable at ${width}, ${theme}`, async ({ browser }) => {
    test.setTimeout(180_000);
    const phone = width < PHONE;
    const context = await browser.newContext({ hasTouch: phone, isMobile: phone && browser.browserType().name() === "chromium" });
    const page = await context.newPage();
    for (const hash of PAGES) {
      await open(page, width, hash, theme);
      expect.soft(await audit(page, phone ? 44 : 0), hash).toEqual([]);
    }
    if (phone) {
      await page.getByRole("button", { name: "Show sidebar" }).click();
      await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(1);
      expect.soft(await audit(page, 44), "the sidebar").toEqual([]);
    }
    await context.close();
  });
}

for (const size of [90, 130]) for (const width of [320, 390, 768, 1440]) {
  test(`the pages fit at ${width} and a UI size of ${size} %`, async ({ page }) => {
    test.setTimeout(180_000);
    for (const hash of PAGES) {
      await open(page, width, hash);
      await page.evaluate((scale) => { document.documentElement.style.setProperty("--ui-scale", String(scale)); window.dispatchEvent(new Event("resize")); }, size / 100);
      await settle(page, hash);
      const faults = (await audit(page, 0)).filter(({ kind }) => kind === "overflow" || kind === "clipped");
      expect.soft(faults, hash).toEqual([]);
    }
  });
}

for (const width of [390, 1440]) {
  test(`a documentation page has the shell's inset, title and edges at ${width}`, async ({ page }) => {
    await open(page, width, "#/docs");
    const title = page.locator(".sh-docs .doc h1:visible");
    await expect(title).toBeVisible();
    const at = await title.evaluate((h1) => {
      const box = h1.getBoundingClientRect();
      const card = h1.closest(".ui-window")!;
      const header = card.querySelector(".ui-window-head")!.getBoundingClientRect();
      return { inset: box.left - h1.closest(".sh-body")!.getBoundingClientRect().left, below: box.top - header.bottom, size: getComputedStyle(h1).fontSize, shell: getComputedStyle(h1.closest(".sh-body")!.querySelector(".sh-h1")!).fontSize };
    });
    expect(Math.abs(at.inset - 16)).toBeLessThanOrEqual(1);
    expect(at.below, "the title starts under the header").toBeGreaterThanOrEqual(0);
    expect(at.size, "the same title size as every other page").toBe(at.shell);
    await page.locator(".sh-docs").evaluate((box) => { box.scrollTop = 420; });
    await expect(page.locator('.sh-body:has(> .sh-docs) > .ui-edge[data-side="top"][data-on]')).toHaveCount(1);
  });
}

for (const width of [390, 1440]) {
  test(`the frame meter covers no button at ${width}`, async ({ page }) => {
    await open(page, width, "#/settings/developer");
    await page.getByRole("switch", { name: "Frame rate meter" }).click();
    const meter = page.locator(".sh-frame-meter");
    await expect(meter).toBeVisible();
    const covered = await meter.evaluate((el) => {
      const a = el.getBoundingClientRect();
      return [...document.querySelectorAll("button, a, input, [role=switch]")].filter((other) => {
        const b = other.getBoundingClientRect();
        // A box that takes no touches (the phone's sticky row) is not covered in any way a person can feel.
        return b.width > 0 && getComputedStyle(other).visibility !== "hidden" && getComputedStyle(other).pointerEvents !== "none" && a.left < b.right && b.left < a.right && a.top < b.bottom && b.top < a.bottom;
      }).map((other) => other.getAttribute("aria-label") ?? other.textContent);
    });
    expect(covered).toEqual([]);
  });
}

for (const width of [390, 1440]) {
  test(`a colour row ends where the other rows' values end at ${width}`, async ({ page }) => {
    await open(page, width, "#/settings/themes");
    const gap = await page.locator(".ui-sp .ui-row-card:visible:has(.cl-colour-dot)").first().evaluate((card) => {
      const mark = card.querySelector(".cl-colour-modes")!.getBoundingClientRect();
      const row = card.querySelector(".ui-sp-row")!;
      const box = (node: Element): string => { const r = node.getBoundingClientRect(); return `${node.className} ${Math.round(r.left)}..${Math.round(r.right)}`; };
      return { end: row.getBoundingClientRect().right - mark.right, pad: Number.parseFloat(getComputedStyle(row).paddingLeft), where: [row, ...row.children].map(box).join(" | ") };
    });
    expect(Math.abs(gap.end - gap.pad), gap.where).toBeLessThanOrEqual(1);
  });
}

/** What stands at the top of the first visible window: its drawn H1, the pill's own words and the heading in the pill's place. */
function topBand(page: Page): Promise<{ h1: string; pill: string; place: string }> {
  return page.evaluate(() => {
    const card = [...document.querySelectorAll<HTMLElement>(".sh-column > .ui-window")].find((el) => el.getClientRects().length)!;
    const plain = (text: string | null | undefined): string => (text ?? "").replace(/\s+/g, " ").trim();
    const heading = card.querySelector<HTMLElement>(".sh-h1");
    const pill = card.querySelector<HTMLElement>(".ui-window-pill")!;
    return {
      h1: heading && heading.getBoundingClientRect().height > 2 && Number(getComputedStyle(heading).opacity) > 0.9 ? plain(heading.textContent) : "",
      pill: plain(pill.querySelector(".ui-window-caption")?.textContent),
      place: pill.hasAttribute("data-heading") ? plain(pill.querySelector(".sh-pill-heading")?.textContent) : "",
    };
  });
}

for (const width of [1100, 1440]) {
  test(`an information page has its heading under the pill, a page that is worked in has none, at ${width} (D432)`, async ({ page }) => {
    // Six pages and then Console are opened one after the other, each one a full load: more than the default 30 s on a shared build VM.
    test.setTimeout(150_000);
    for (const hash of ["#/mesh", "#/mesh/nodes/1", "#/mesh/access-rules", "#/settings/themes", "#/settings/connection", "#/settings/developer"]) {
      await open(page, width, hash);
      await expect.poll(async () => (await topBand(page)).h1, hash).not.toBe("");
      expect.soft((await topBand(page)).place, hash).toBe("");
    }
    // The Console list is read, so it has its heading (d834325d2a: "there is no console heading here?"); a terminal is worked
    // in and has none (D424).
    await open(page, width, "#/console");
    await expect.poll(async () => (await topBand(page)).h1).toBe("Console");
    await page.locator(".sh-content:visible .ui-grouped-row", { hasText: "shell" }).first().click();
    const terminal = page.locator(".ui-window:visible:has(.terminal-host)").first();
    await expect(terminal).toBeVisible();
    expect(await terminal.evaluate((card) => {
      const heading = card.querySelector<HTMLElement>(".sh-h1");
      return heading && heading.getBoundingClientRect().height > 2 && Number(getComputedStyle(heading).opacity) > 0.9 ? heading.textContent : "";
    })).toBe("");
  });
}

test("only the content of a window that the row's edge cuts fades", async ({ page }) => {
  await open(page, 1024, "#/mesh");
  await page.locator(".ui-grouped-row").first().click();
  for (let i = 0; i < 2; i++) await page.locator(".sh-column > .ui-window:visible [data-action='split-right']").last().dispatchEvent("click", { altKey: true });
  const row = page.locator(".sh-window-strip");
  await expect.poll(() => row.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeGreaterThan(100);
  await row.evaluate((el) => el.scrollTo({ left: 60, behavior: "instant" }));
  await expect.poll(() => row.evaluate((el) => {
    const box = el.getBoundingClientRect();
    const all = [...el.querySelectorAll<HTMLElement>(".sh-column > .ui-window")].filter((card) => card.getClientRects().length).map((card) => {
      const r = card.getBoundingClientRect();
      const content = card.querySelector<HTMLElement>(".sh-body > :is(.sh-content, .sh-live-body)")!;
      return { cut: r.left < box.left - 1 || r.right > box.right + 1, fades: getComputedStyle(content).maskImage.includes("gradient"), fill: getComputedStyle(card).maskImage };
    });
    return all.some(({ cut }) => cut) && all.every(({ cut, fades, fill }) => cut === fades && fill === "none");
  })).toBe(true);
});

test("a selected theme has one mark: its border, and no tick", async ({ page }) => {
  await open(page, 390, "#/settings/themes");
  await expect(page.locator(".ui-theme[data-selected]:visible")).toHaveCount(1);
  await expect(page.locator(".sh-root :is(.ui-theme-tick, .ui-sp-tick):visible")).toHaveCount(0);
});

test("the first group of every page starts at the content's edge", async ({ page }) => {
  // Under the tools of the access rules the group has its usual 24 px, as in the mockup: the toolbar itself adds 12 of them.
  // No Settings page is listed: Layout was the only one whose first group met this rule. Every live Settings page (Appearance,
  // This device, Developer, Shortcuts, a host's Details) still stands 24 px below the edge on dev, which is reported on #803 (FIX-TA1)
  // rather than hidden by a page that happens to pass.
  for (const [hash, gap] of [["#/console", "0px"], ["#/mesh/nodes/1", "0px"], ["#/mesh/access-rules", "12px"]] as const) {
    await open(page, 1440, hash);
    const margin = await page.locator(".sh-content:visible :is(.ui-kv-group, .ui-ts-title):visible").first().evaluate((title) => getComputedStyle(title).marginTop);
    expect.soft(margin, `the gap above the first group of ${hash}`).toBe(gap);
  }
});

test("the arrows preview a row, Escape goes back and Return keeps it", async ({ page }) => {
  await open(page, 1440, "#/console");
  const at = page.url();
  const head = page.locator('.sh-block-app .bm-sec[data-id="console"] > .bm-head');
  await head.focus();
  // The last row of Console is above the next section's head.
  for (let step = 0; step < 6; step++) {
    if (await page.evaluate(() => document.activeElement?.closest(".bm-sec")?.getAttribute("data-id") === "mesh")) break;
    await page.keyboard.press("ArrowDown");
  }
  await expect(page.locator(".sh-h1:visible").first()).toHaveText("Mesh");
  expect(page.url(), "a preview does not change the address").toBe(at);
  await page.keyboard.press("Escape");
  await expect(page.locator(".sh-h1:visible").first()).toHaveText("Console");
  await page.locator('.sh-block-app .bm-sec[data-id="mesh"] > .bm-head').focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/#\/mesh$/);
});

test("folding a section under the focus leaves the tab stop on a visible row", async ({ page }) => {
  await open(page, 1440, "#/console");
  await page.locator('.sh-block-app .bm-sec[data-id="console"] .bm-leaf').first().focus();
  // The address moves to another section while the focus stays on the row that is now folded away.
  await page.evaluate(() => { location.hash = "#/mesh"; });
  await expect(page.locator(".sh-h1:visible").first()).toHaveText("Mesh");
  await expect.poll(() => page.evaluate(() => {
    const stops = [...document.querySelectorAll<HTMLElement>('.sh-block-app [tabindex="0"]')];
    return stops.length === 1 && !stops[0]!.closest(".bm-sec:not([data-open]) .bm-fold");
  })).toBe(true);
});

test("walking down the sidebar with the arrows never drops the focus", async ({ page }) => {
  await open(page, 1440, "#/console");
  await page.locator('.sh-block-app .bm-sec[data-id="console"] > .bm-head').focus();
  // Every moment the focus rests on the page body, with the row it left. The keys come back to back, as a held key's repeats do.
  await page.evaluate(() => {
    const drops: string[] = [];
    (window as unknown as { drops: string[] }).drops = drops;
    let row = "";
    document.addEventListener("focusin", (event) => { row = (event.target as HTMLElement).textContent?.trim().slice(0, 30) ?? ""; });
    document.addEventListener("focusout", () => requestAnimationFrame(() => { if (document.activeElement === document.body) drops.push(row); }));
  });
  for (let step = 0; step < 30; step++) await page.keyboard.press("ArrowDown");
  // Two frames let a late redraw settle before the drops are read.
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  expect(await page.evaluate(() => (window as unknown as { drops: string[] }).drops), "rows the focus left for the page body").toEqual([]);
});

test("Escape in a terminal goes to the terminal, not to the maximised window", async ({ page }) => {
  await open(page, 1440, "#/console");
  await page.locator(".sh-content:visible .ui-grouped-row", { hasText: "shell" }).first().click();
  const terminal = page.locator(".ui-window:visible:has(.terminal-host)").first();
  await expect(terminal).toBeVisible();
  await terminal.getByRole("button", { name: "Maximise" }).click();
  await expect(page.locator(".ui-window[data-maximised]")).toHaveCount(1);
  await terminal.locator(".terminal-host").click();
  await page.keyboard.press("Escape");
  await expect(page.locator(".ui-window[data-maximised]")).toHaveCount(1);
});

test("the browser's bars have the page's colour", async ({ page }) => {
  for (const theme of ["ink", "paper"]) {
    await open(page, 390, "#/mesh", theme);
    const colours = await page.evaluate(() => {
      const probe = document.createElement("i");
      probe.style.color = document.querySelector('meta[name="theme-color"]')?.getAttribute("content") ?? "";
      document.body.append(probe);
      const bar = getComputedStyle(probe).color;
      probe.remove();
      return { bar, page: getComputedStyle(document.body).backgroundColor };
    });
    expect.soft(colours.bar, theme).toBe(colours.page);
  }
});

test("a maximised window covers the app and Escape brings it back", async ({ page }) => {
  await open(page, 1440, "#/mesh");
  // The only window has no Maximise (09c2fe33b2), so a node opens a second one beside the list first.
  await page.locator(".ui-grouped-row").first().click();
  await expect(page.locator(".sh-column > .ui-window:visible")).toHaveCount(2);
  await page.locator(".sh-column > .ui-window:visible").first().getByRole("button", { name: "Maximise" }).click();
  // The pointer's maximise glides; the window is measured at its rest.
  await expect.poll(() => page.locator(".ui-window[data-maximised]").boundingBox()).toEqual({ x: 0, y: 0, width: 1440, height: 900 });
  await page.keyboard.press("Escape");
  await expect(page.locator(".ui-window[data-maximised]")).toHaveCount(0);
});

test("the phone's sidebar is a slide-over: the page moves aside and leaves a strip, and it lists every section", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true });
  const page = await context.newPage();
  await open(page, 390, "#/mesh");
  await page.getByRole("button", { name: "Show sidebar" }).click();
  // Owner, 2026-12-06: the drawer is the desktop sidebar's list, the section on screen open; the heading above it is not drawn.
  await expect(page.locator(".sh-sidebar .bm-head:visible").first()).toBeVisible();
  expect(await page.locator(".sh-sidebar .bm-head:visible").count(), "every section is listed").toBeGreaterThan(1);
  await expect(page.locator(".sh-sidebar .bm-sec[data-open] > .bm-head")).toContainText("Mesh");
  // Owner, 2026-12-04: a slide-over, not a separate page. Since kayg's 2026-12-09 slide-over (D487): the page and its bar slide right by
  // 73 % as one card and the sidebar lies still under them at x 0, so a 27 % strip of the page shows beside it.
  const travel = Math.round(390 * 0.73);
  await expect.poll(() => page.locator(".sh-sidebar").evaluate((el) => Math.round(el.getBoundingClientRect().right))).toBe(travel);
  await expect.poll(() => page.locator(".sh-main").evaluate((el) => Math.round(el.getBoundingClientRect().left)), "the page slid aside").toBe(travel);
  await page.locator(".sh-sidebar .bm-leaf", { hasText: "nix-cache" }).click();
  await expect(page.locator(".sh-h1:visible").first()).toHaveText("nix-cache");
  // Choosing a row closes it: the page slides back over the sidebar.
  await expect(page.locator(".sh-root[data-phone-sidebar]")).toHaveCount(0);
  await expect.poll(() => page.locator(".sh-main").evaluate((el) => Math.round(el.getBoundingClientRect().left))).toBe(0);
  await context.close();
});

for (const width of [320, 390, 430]) {
  test(`the search's placeholder is whole on a phone at ${width} (#1091)`, async ({ browser }) => {
    const context = await browser.newContext({ hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
    const page = await context.newPage();
    await open(page, width, "#/mesh");
    await page.locator(".sh-search-button").click();
    const input = page.locator("#palette-input");
    await expect(input).toBeVisible();
    // The screenshot shows the open palette with its rows, not the frame it grows in from.
    await expect(page.locator("#palette .result").first()).toBeVisible();
    await page.locator("#palette").evaluate((palette) => Promise.all(palette.getAnimations().map((motion) => motion.finished)));
    // A field does not report its placeholder's width, so a span with the placeholder's own font and spacing is measured
    // against the room the field gives its text (its content box).
    const fit = await input.evaluate((field: HTMLInputElement) => {
      const style = getComputedStyle(field, "::placeholder");
      const probe = document.createElement("span");
      probe.textContent = field.placeholder;
      Object.assign(probe.style, { position: "fixed", whiteSpace: "pre", font: style.font, letterSpacing: style.letterSpacing, visibility: "hidden" });
      document.body.append(probe);
      const text = probe.getBoundingClientRect().width;
      probe.remove();
      const own = getComputedStyle(field);
      const room = field.clientWidth - parseFloat(own.paddingLeft) - parseFloat(own.paddingRight);
      return { text, room, placeholder: field.placeholder };
    });
    await page.screenshot({ path: tracerEvidencePath(`p1091-palette-${width}.png`) });
    expect(fit.text, `"${fit.placeholder}" is ${fit.text.toFixed(1)} px in a ${fit.room.toFixed(1)} px field`).toBeLessThanOrEqual(fit.room);
    await context.close();
  });
}

for (const width of [390, 1440]) {
  test(`scrolling puts the heading in the pill's place at ${width}, and only the top brings the pill back (D432)`, async ({ browser }) => {
    const context = await browser.newContext({ hasTouch: width < PHONE });
    const page = await context.newPage();
    await open(page, width, "#/settings/themes");
    const heading = page.locator(".sh-h1:visible").first();
    const body = page.locator(".sh-content:visible").first();
    const scrollTo = (top: number): Promise<void> => body.evaluate((el, y) => { el.scrollTop = y; }, top);
    await expect(heading).toHaveCSS("opacity", "1");
    // The blur is one short run at the very top: what stands at the header's end is nearly sharp.
    await scrollTo(200);
    // A phone's page edge is not drawn (shell.css, as in the mockup): the sticky row's own band is the blur, ending 8 px under its words (#839).
    const edge = width < PHONE ? page.locator(".sh-compact-title[data-on] .sh-compact-band").first() : page.locator('.sh-body > .ui-edge[data-side="top"][data-on]').first();
    await expect(edge).toBeVisible();
    // The desktop edge covers the header's row (PRODBUG-1220) and ends 8 px under the words in the pill (#839); the bounds here are loose
    // upper limits, `shell-edge-band.spec.ts` holds the exact rule.
    const band = (await edge.boundingBox())!;
    const head = width < PHONE ? undefined : (await page.locator(".ui-window-head:visible").first().boundingBox())!;
    const below = head ? band.y + band.height - (head.y + head.height) : band.height;
    expect(below).toBeLessThanOrEqual(width < PHONE ? 88 : 48);
    if (width < PHONE) {
      // A phone has no pill: the dock names the page, and scrolling does not change its words.
      await expect(page.locator(".sh-dock-name").first()).toContainText("Appearance");
      await context.close();
      return;
    }
    const pill = page.locator(".ui-window-pill:visible").first();
    const label = await pill.getAttribute("aria-label");
    const words = (await topBand(page)).pill;
    // The page's heading stands in the pill from the first scroll until the first section's heading reaches the header. Since
    // 190e7e21ff that section (Presets) leads the page, about 98 px down, so the page's heading is read half way to it, not at 120.
    const firstSection = await body.evaluate((el) => {
      const group = el.querySelector<HTMLElement>(".ui-kv-group, .ui-ts-title");
      return group ? group.getBoundingClientRect().top - el.getBoundingClientRect().top + el.scrollTop : 0;
    });
    expect(firstSection).toBeGreaterThan(40);
    for (const [top, want] of [[Math.round(firstSection / 2), "Appearance"], [400, "Colour"], [99_999, ""]] as const) {
      await scrollTo(top);
      await expect.poll(async () => (await topBand(page)).place, String(top)).toContain(want);
      // The words are on screen once: the heading they came from is not drawn, but stays in the page.
      const handed = page.locator(".sh-body:visible [data-handed]");
      await expect(handed).toHaveCount(1);
      await expect(handed).toHaveCSS("opacity", "0");
      expect((await topBand(page)).place).toContain((await handed.textContent())!.trim());
      // The pill's own words never change, and it is still the same button.
      expect(await topBand(page)).toMatchObject({ pill: words, h1: "" });
      await expect(pill).toHaveAttribute("aria-label", label!);
    }
    // All of the heading is the pill: it opens the menu, and it covers no action.
    await expect.poll(() => pill.evaluate((el) => el.getBoundingClientRect().right - el.querySelector(".sh-pill-heading")!.getBoundingClientRect().right)).toBeGreaterThanOrEqual(0);
    await pill.click();
    await expect(page.getByRole("menuitem").first()).toBeVisible();
    await page.keyboard.press("Escape");
    // The header hands its wheel on to the page. (The band's covered part no longer ends at the header: since #839 the whole band is
    // its ramp and ends 8 px under the pill's words, which shell-edge-band.spec.ts holds.)
    const header = (await page.locator(".ui-window-head:visible").first().boundingBox())!;
    // Owner, 2026-12-04: no fade over the content, only the blur.
    await expect(body).toHaveCSS("mask-image", "none");
    await scrollTo(400);
    await page.mouse.move(header.x + header.width / 2, header.y + header.height / 2);
    await page.mouse.wheel(0, -80);
    await expect.poll(() => body.evaluate((el) => el.scrollTop)).toBeLessThan(400);
    await scrollTo(0);
    await expect.poll(async () => (await topBand(page)).place).toBe("");
    await expect(page.locator("[data-handed]")).toHaveCount(0);
    await expect(heading).toHaveCSS("opacity", "1");
    await context.close();
  });
}

test("a dragged window carries a live copy, says where it would land and moves there", async ({ page }) => {
  await open(page, 1440, "#/mesh");
  await page.locator(".ui-grouped-row").first().click();
  const windows = page.locator(".sh-column > .ui-window:visible");
  await expect(windows).toHaveCount(2);
  const left = (await windows.nth(0).boundingBox())!;
  const right = (await windows.nth(1).boundingBox())!;
  const pill = windows.nth(0).locator(".ui-window-pill");
  const at = (await pill.boundingBox())!;
  const name = await pill.locator(".ui-window-host").textContent();
  await page.mouse.move(at.x + 20, at.y + 10);
  await page.mouse.down();
  await page.mouse.move(at.x + 60, at.y + 120, { steps: 4 });
  await expect(page.locator(".sh-ghost-window .ui-window-host")).toHaveText(name!);
  await expect(windows.nth(0)).toHaveAttribute("data-lifted", "");
  await page.mouse.move(right.x + right.width / 2, right.y + right.height / 2, { steps: 4 });
  await expect(page.locator(".sh-drop-label")).toHaveText(/^Swap with /);
  await page.mouse.move(right.x + right.width / 2, right.y + right.height - 60, { steps: 4 });
  await expect(page.locator(".sh-drop-label")).toHaveText(/^Put below /);
  // Escape leaves everything as it was.
  await page.keyboard.press("Escape");
  await expect(page.locator(".sh-ghost, .sh-drop, [data-lifted]")).toHaveCount(0);
  await page.mouse.up();
  expect((await windows.nth(0).boundingBox())!.width).toBeCloseTo(left.width, 0);
  await page.mouse.move(at.x + 20, at.y + 10);
  await page.mouse.down();
  await page.mouse.move(right.x + right.width - 20, right.y + 300, { steps: 5 });
  await expect(page.locator(".sh-drop-label")).toHaveText("New column here");
  await page.mouse.up();
  await expect(page.locator(".sh-ghost, .sh-drop, [data-lifted]")).toHaveCount(0);
  await expect.poll(async () => (await page.locator(".sh-column > .ui-window:visible", { has: page.locator(".ui-window-host", { hasText: name! }) }).last().boundingBox())!.x).toBeGreaterThan(left.width / 2);
});

test("a sideways swipe over any window moves the row and settles on a column", async ({ page }) => {
  await open(page, 1024, "#/mesh");
  await page.locator(".ui-grouped-row").first().click();
  for (let i = 0; i < 2; i++) await page.locator(".sh-column > .ui-window:visible [data-action='split-right']").last().dispatchEvent("click", { altKey: true });
  const row = page.locator(".sh-window-strip");
  await expect.poll(() => row.evaluate((el) => el.scrollWidth - el.clientWidth)).toBeGreaterThan(100);
  await row.evaluate((el) => el.scrollTo({ left: 0, behavior: "instant" }));
  await expect.poll(() => row.evaluate((el) => el.scrollLeft)).toBe(0);
  await page.mouse.move(600, 500);
  await page.mouse.wheel(60, 0);
  // It goes on to a column's start, which is at the row's own left edge.
  await expect.poll(() => row.evaluate((el) => {
    const start = el.getBoundingClientRect().left;
    return el.scrollLeft > 60 && ([...el.querySelectorAll(".sh-column")].some((c) => Math.abs(c.getBoundingClientRect().left - start) < 14) || el.scrollLeft >= el.scrollWidth - el.clientWidth - 1);
  })).toBe(true);
});

test("the keys go to a window, move it and put the layout back", async ({ page }) => {
  await open(page, 1440, "#/mesh");
  await page.locator(".ui-grouped-row").first().click();
  const windows = page.locator(".sh-column > .ui-window:visible");
  await expect(windows).toHaveCount(2);
  const names = (): Promise<string[]> => page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-column > .ui-window")].filter((w) => w.getClientRects().length)
    .sort((a, b) => a.getBoundingClientRect().left - b.getBoundingClientRect().left).map((w) => w.querySelector(".ui-window-host")!.textContent!));
  const before = await names();
  await windows.first().locator(".ui-grouped-row").first().focus();
  await page.keyboard.press("Control+Shift+Alt+ArrowRight");
  await expect.poll(names).toEqual([...before].reverse());
  // The moved window kept the keys, so the other one is now on its left.
  await page.keyboard.press("Control+Shift+ArrowLeft");
  await expect.poll(() => page.evaluate(() => document.activeElement?.closest(".ui-window")?.querySelector(".ui-window-host")?.textContent)).toBe(before[1]);
  await page.locator(".ui-window[data-active] .ui-window-pill").click();
  for (const name of ["Copy link", "Make wider", "Make narrower", "Reset layout", "Close window"]) await expect(page.getByRole("menuitem", { name })).toBeVisible();
  await page.getByRole("menuitem", { name: "Reset layout" }).click();
  await expect(windows).toHaveCount(1);
  await expect(page.locator(".ui-anchored-popover")).toHaveCount(0);
  await page.keyboard.press("Control+Shift+Backslash");
  await expect(page.locator(".sh-root[data-sidebar-closed]")).toHaveCount(1);
});

test("the Quick Terminal is one card that drags, resizes, docks and grows out of the search", async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem("infraternal.quick-terminal", "1"));
  await open(page, 1440, "#/mesh");
  await page.keyboard.press("Control+Shift+KeyK");
  await page.locator("#palette-input").fill("on test-host");
  const palette = (await page.locator("#palette").boundingBox())!;
  // The palette also lists "Open shell on test-host", which opens a window. The card's row is the one whose hint says "card".
  const row = page.locator("#palette .result", { hasText: /shell on test-host\s*card$/ });
  await expect(row).toBeVisible();
  await expect(page.locator("#palette .palette-input")).toHaveCSS("border-bottom-width", "0px");
  await row.click();
  const card = page.locator(".ui-follow-panel");
  await expect(card).toBeVisible();
  // The copy of the search leaves when the card is its own size.
  await expect(page.locator(".ui-follow-ghost")).toHaveCount(0);
  await expect.poll(() => card.evaluate((el: HTMLElement) => Math.abs(el.getBoundingClientRect().width - el.offsetWidth))).toBeLessThan(0.5);
  const at = (await card.boundingBox())!;
  expect(at.x).not.toBeCloseTo(palette.x, 0);
  // Drag by the header's empty part.
  await page.mouse.move(at.x + at.width / 2, at.y + 20);
  await page.mouse.down();
  await page.mouse.move(at.x + at.width / 2 - 100, at.y - 60, { steps: 5 });
  await page.mouse.up();
  const moved = (await card.boundingBox())!;
  expect(moved.x).toBeCloseTo(at.x - 100, 0);
  expect(moved.width).toBeCloseTo(at.width, 0);
  // Resize from the west edge.
  await page.mouse.move(moved.x + 1, moved.y + 200);
  await page.mouse.down();
  await page.mouse.move(moved.x + 61, moved.y + 200, { steps: 4 });
  await page.mouse.up();
  expect((await card.boundingBox())!.width).toBeCloseTo(moved.width - 60, 0);
  // It is remembered, and a key hides and shows it at once.
  await page.keyboard.press("Control+Shift+KeyK");
  await page.keyboard.press("Escape");
  await page.keyboard.press("Control+Backquote");
  await expect(card).toBeHidden();
  await page.keyboard.press("Control+Backquote");
  expect((await card.boundingBox())!.width).toBeCloseTo(moved.width - 60, 0);
  // A window behind it can be used at the same time.
  const list = page.locator(".sh-column > .ui-window:visible").first();
  await list.locator(".ui-window-pill").click();
  await page.keyboard.press("Escape");
  await expect(card).toBeVisible();
  await page.keyboard.press("Control+Shift+Backquote");
  await expect(card).toBeHidden();
  await expect(page.locator(".sh-column > .ui-window:visible")).toHaveCount(2);
  // A header drag to a column's edge docks it there; anywhere else it is only put down.
  await page.keyboard.press("Control+Backquote");
  await expect(card).toBeVisible();
  const back = (await card.boundingBox())!;
  const first = (await list.boundingBox())!;
  await page.mouse.move(back.x + back.width / 2, back.y + 20);
  await page.mouse.down();
  await page.mouse.move(first.x + first.width / 2, 400, { steps: 4 });
  await expect(page.locator(".sh-drop[data-on]")).toHaveCount(0);
  await page.mouse.move(first.x + 12, 400, { steps: 4 });
  await expect(page.locator(".sh-drop-label")).toHaveText("New column here");
  await page.mouse.up();
  await expect(card).toBeHidden();
  await expect(page.locator(".sh-column > .ui-window:visible")).toHaveCount(3);
});

test("the Quick Terminal's sheet follows a swipe from the right edge", async ({ browser }) => {
  const context = await browser.newContext({ hasTouch: true });
  const page = await context.newPage();
  await page.addInitScript(() => localStorage.setItem("infraternal.quick-terminal", "1"));
  await open(page, 390, "#/mesh");
  const touch = (type: string, x: number): Promise<void> => page.evaluate(([kind, at]) => {
    const target = document.elementFromPoint(380, 400)!;
    const point = new Touch({ identifier: 1, target: (window as unknown as { swipeTarget?: Element }).swipeTarget ??= target, clientX: at as number, clientY: 400 });
    const last = kind === "touchend";
    (window as unknown as { swipeTarget: Element }).swipeTarget.dispatchEvent(new TouchEvent(kind as string, { bubbles: true, cancelable: true, touches: last ? [] : [point], changedTouches: [point] }));
  }, [type, x] as const);
  await touch("touchstart", 386);
  await touch("touchmove", 360);
  await touch("touchmove", 286);
  const card = page.locator(".ui-follow-panel");
  const half = (await card.boundingBox())!;
  expect(half.x).toBeGreaterThan(270);
  await touch("touchmove", 120);
  await touch("touchend", 120);
  await expect.poll(async () => Math.round((await card.boundingBox())!.x)).toBe(8);
  await context.close();
});

for (const width of [320, 390, 430]) {
  test(`every palette row shows its whole name and description, one layout to a group, on a phone at ${width} (#1092)`, async ({ browser }) => {
    const context = await browser.newContext({ hasTouch: true, isMobile: browser.browserType().name() === "chromium" });
    const page = await context.newPage();
    await open(page, width, "#/mesh");
    await page.locator(".sh-search-button").click();
    // The first open of a fresh page waits for the search index, about 5 s on a shared build host, so this waits as long as a page load.
    await expect(page.locator("#palette .result").first()).toBeVisible({ timeout: 15_000 });
    await page.locator("#palette").evaluate((palette) => Promise.all(palette.getAnimations().map((motion) => motion.finished)));
    await page.screenshot({ path: tracerEvidencePath(`p1092-palette-${width}.png`) });
    // TASTE "Option rows: name left, description right, subtitle when narrow": a description that does not fit beside its name
    // goes under it, for every row of that list, and no text ends in an ellipsis. Rows with a text match lay out their own way.
    const faults = await page.locator("#palette-results").evaluate((list) => {
      const out: string[] = [];
      const modes = new Map<string, Set<string>>();
      let group = "";
      for (const node of list.children) {
        if (node.classList.contains("group-label")) { group = node.textContent ?? ""; continue; }
        if (!node.matches(".result:not(.has-snippet)")) continue;
        const label = node.querySelector<HTMLElement>(":scope > .result-label");
        const hint = node.querySelector<HTMLElement>(":scope > .result-hint");
        if (!label || !hint?.textContent) continue;
        const name = `${group}: ${label.textContent}`;
        if (label.scrollWidth > label.clientWidth + 1) out.push(`${name}: the name is cut (${label.scrollWidth} > ${label.clientWidth})`);
        if (hint.scrollWidth > hint.clientWidth + 1) out.push(`${name}: "${hint.textContent}" is cut (${hint.scrollWidth} > ${hint.clientWidth})`);
        if (node.classList.contains("has-detail")) continue;
        const under = hint.getBoundingClientRect().top >= label.getBoundingClientRect().bottom - 1;
        modes.set(group, (modes.get(group) ?? new Set()).add(under ? "under" : "beside"));
      }
      for (const [name, seen] of modes) if (seen.size > 1) out.push(`${name}: rows mix descriptions beside and under their names`);
      return out;
    });
    expect(faults).toEqual([]);
    await context.close();
  });
}
