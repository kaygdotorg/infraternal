// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A toggle chip (`.ui-chip[aria-pressed]`, packages/ui) keeps its 34 px look on a touch screen but must be pressable on a
 * 44 px target (TASTE, design-foundations). The target is an invisible `::after`, so the chip's own box does not grow.
 *
 * No screen of the shell uses a toggle chip yet (the keys filter will), so the spec puts the shared component's own markup
 * (`ui-chip` + `ui-chip-label`, `aria-pressed`) into the real shell page, which loads the shipped stylesheet, and checks at
 * 393 px with touch: the box is still 34 px tall; the `::after` slop makes the hit area at least 44 px tall; and a point 4 px
 * above the chip's top edge (inside the slop, outside the chip) still lands on that chip. On a fine pointer there is no slop.
 */
import { expect, test, type Page } from "playwright/test";

/** Loads the shell and adds one row of toggle chips (one pressed) at the top of the page, above everything else. */
const open = async (page: Page): Promise<void> => {
  await page.goto("/?mock=1&theme=ink&bg=none");
  await page.waitForLoadState("load");
  await page.evaluate(() => {
    const row = document.createElement("div");
    row.id = "chip-row";
    row.style.cssText = "position:fixed;top:60px;left:8px;z-index:99999;display:flex;flex-wrap:wrap;gap:0.375rem";
    for (const [i, name] of ["All", "Online", "Offline", "Expiring soon"].entries()) {
      const b = document.createElement("button");
      b.type = "button";
      b.className = "ui-chip";
      b.setAttribute("aria-pressed", String(i === 0));
      b.innerHTML = `<span class="ui-chip-label">${name}</span>`;
      row.append(b);
    }
    document.body.append(row);
  });
};

/** Each chip's visible box, and its `::after` slop read from computed style (px). */
const measure = (page: Page) => page.evaluate(() => [...document.querySelectorAll<HTMLElement>("#chip-row .ui-chip")].map((c) => {
  const r = c.getBoundingClientRect();
  const a = getComputedStyle(c, "::after");
  const slop = a.content === "none" || a.content === "normal" ? 0 : Math.abs(parseFloat(a.top)) + Math.abs(parseFloat(a.bottom));
  const hit = document.elementFromPoint(r.left + r.width / 2, r.top - 4); // 4 px above the edge: inside the 5 px slop
  return { label: c.textContent, height: r.height, hit: r.height + slop, aboveHits: hit === c };
}));

test.describe("touch", () => {
  test.use({ viewport: { width: 393, height: 852 }, hasTouch: true, isMobile: true });
  test("every toggle chip has a hit area of at least 44 px and keeps its 34 px look", async ({ page }) => {
    await open(page);
    const chips = await measure(page);
    expect(chips.length).toBe(4);
    for (const c of chips) {
      expect(c.height, `${c.label} look`).toBeCloseTo(34, 0);
      expect(c.hit, `${c.label} hit area`).toBeGreaterThanOrEqual(44);
      expect(c.aboveHits, `${c.label}: a press 4 px above the chip lands on it`).toBe(true);
    }
  });
});

test("a fine pointer gets no slop", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await open(page);
  for (const c of await measure(page)) expect(c.hit).toBe(c.height);
});
