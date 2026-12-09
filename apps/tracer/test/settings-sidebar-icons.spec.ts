// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Every row under Settings in the live sidebar has a mark of its own, at the shell's icon size (#840, #691; TASTE "Enough
 * icons", "A mark shows the thing itself"). The unit test (src/shell/sections/settings-icons.test.ts) holds the pages the
 * Settings module registers. This spec reads what the person sees, including the pages other sections add (Access, People,
 * Connection), on a desktop sidebar and in the phone drawer.
 *
 * What is held, at 1440×900 with a mouse and 393×852 with touch:
 * - no two neighbouring Settings rows share a mark;
 * - no Settings row repeats the mark of a top-level row (the Settings head itself, Mesh, Secrets…);
 * - no two Settings rows share a mark anywhere in the list;
 * - every row's icon box is exactly the shell's icon token, `--sh-icon` (16 px desktop, 20 px touch today), and all icons share one x.
 *
 * Screenshots go outside the checkout (`tracerEvidencePath`).
 */
import { mkdirSync } from "node:fs";
import { expect, test } from "playwright/test";
import { tracerEvidencePath } from "./evidence-path";

/** Where this spec saves its screenshots. */
const captures = tracerEvidencePath("settings-sidebar-icons");
mkdirSync(captures, { recursive: true });

/** A desktop with a mouse and a phone with touch, the two ways the sidebar is drawn. */
const SIZES = [{ name: "desktop", w: 1440, h: 900, touch: false }, { name: "phone", w: 393, h: 852, touch: true }] as const;

for (const size of SIZES) {
  test(`Settings rows each have their own mark at the icon token, ${size.name}`, async ({ browser }) => {
    // Reduced motion: the phone drawer slides in over 240 ms; measuring or capturing mid-slide would read the wrong x.
    const context = await browser.newContext({ viewport: { width: size.w, height: size.h }, hasTouch: size.touch, isMobile: size.touch, deviceScaleFactor: 2, reducedMotion: "reduce" });
    try {
      const page = await context.newPage();
      await page.request.post("/__mock/reset");
      await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
      await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/settings/you/passkeys");
      await expect(page.locator(".sh-root .sh-column > .ui-window:visible").first()).toBeVisible({ timeout: 60_000 });
      if (size.touch) await page.getByRole("button", { name: /^Show (sidebar|hosts)/ }).first().click({ timeout: 15_000 });
      const leaves = page.locator(".bm-leaf[data-id^='#/settings']:visible");
      await expect.poll(() => leaves.count(), { timeout: 15_000 }).toBeGreaterThan(15);

      const { rows: seen, heads } = await page.evaluate(() => {
        /** A row's mark as markup, so two rows compare by the glyph they draw. */
        const mark = (row: Element): string => row.querySelector("svg")?.innerHTML.trim() ?? "";
        const rows = [...document.querySelectorAll(".bm-leaf[data-id^='#/settings']")].filter((row) => row.getClientRects().length);
        const heads = [...document.querySelectorAll(".bm-sec > .bm-head")].filter((head) => head.getClientRects().length)
          .map((head) => ({ title: head.textContent!.trim(), mark: mark(head) }));
        return { heads, rows: rows.map((row) => {
          // A row without an svg reports no box, so the assertions below name it instead of the page throwing.
          const box = row.querySelector("svg")?.getBoundingClientRect();
          // Resolve the token where the icon is drawn: a probe sized by it, in the row itself.
          const probe = row.appendChild(document.createElement("i"));
          probe.style.cssText = "position: absolute; width: var(--sh-icon); height: 0; visibility: hidden";
          const token = probe.getBoundingClientRect().width;
          probe.remove();
          return { title: row.textContent!.trim(), mark: mark(row), w: box?.width ?? 0, h: box?.height ?? 0, x: box?.left ?? Number.NaN, token };
        }) };
      });
      await page.mouse.move(size.w - 2, size.h - 2);
      await page.screenshot({ path: `${captures}/${size.name}.png` });

      // With no heads found, the head check below would pass by finding nothing to compare.
      expect(heads.length, "top-level section heads").toBeGreaterThan(0);
      const headMarks = new Map(heads.map((head) => [head.mark, head.title] as const));
      const neighbours = seen.slice(1).flatMap((row, index) => row.mark === seen[index]!.mark ? [`${seen[index]!.title} / ${row.title}`] : []);
      const likeHead = seen.flatMap((row) => headMarks.has(row.mark) ? [`${row.title} = ${headMarks.get(row.mark)}`] : []);
      const first = new Map<string, string>();
      const twice = seen.flatMap((row) => {
        const earlier = first.get(row.mark);
        if (!earlier) first.set(row.mark, row.title);
        return earlier ? [`${earlier} / ${row.title}`] : [];
      });
      const offToken = seen.filter((row) => row.w !== row.token || row.h !== row.token).map((row) => `${row.title} ${row.w}×${row.h} vs ${row.token}`);
      const xs = new Set(seen.map((row) => row.x));

      expect(seen.every((row) => row.mark !== ""), "every Settings row draws a mark").toBe(true);
      expect(neighbours, "neighbouring rows with one mark").toEqual([]);
      expect(likeHead, "rows wearing a top-level row's mark").toEqual([]);
      expect(twice, "rows sharing a mark").toEqual([]);
      // The size itself is the token's business (16 desktop; touch is 20 today, and 18 vs 20 is an open owner question), so
      // this only holds that every icon follows it.
      expect(seen[0]!.token).toBeGreaterThan(0);
      expect(offToken, "icons off the --sh-icon token").toEqual([]);
      expect([...xs], "icon x positions").toHaveLength(1);
    } finally {
      await context.close();
    }
  });
}
