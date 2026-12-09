// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Entity chips match the sentence they sit in (#580, TASTE "Chips match their text"). The chips the access rules draw
 * are measured where they are, then copied into four other sentences: body text, a bold title, an upper-case eyebrow
 * heading, and a container that sizes its own icons (`.x svg { width: 22px }`, as the sign-in card does). In every one:
 * - the chip writes in the Interface font, at the size and weight of the sentence, and never upper-cases a name;
 * - its icon is drawn as big as the sentence's capitals: its longer side, height or width, is one cap height (within
 *   12 %), so a wide mark is as big as a tall one;
 * - the icon's centre is within half a pixel of the text's optical centre (half a cap above the baseline);
 * - a tag says "#" or "tag", not both: its chip shows `ci` after the `#`, and "tag" is only spoken.
 */
import { expect, test } from "playwright/test";

/** One chip's measurements: its font against its sentence's, its icon against the text's capitals. */
type Row = { where: string; kind: string; family: string; ui: string; weight: string; aroundWeight: string; size: string; aroundSize: string; transform: string; inkOverCap: number; centreOff: number };

test("a tag chip shows its bare name after the # and speaks the word tag", async ({ page }) => {
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g2", from: "tag:ci", to: "studio-mac" }], rules: true } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh/access-rules");
  const chip = page.locator(".sh-content .ui-entity[data-kind='tag']").first();
  await expect(chip.locator(".ui-entity-name")).toHaveText("ci", { timeout: 15_000 });
  await expect(chip).toHaveText("tag ci");
});

test("every chip's icon is cap-height and optically centred, and its text uses the sentence's font", async ({ page }) => {
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.request.post("/__mock/reset");
  await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }, { id: "g2", from: "tag:ci", to: "studio-mac" }], rules: true } });
  await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
  await page.goto("/?mock=1&proto=product&fresh=1&theme=ink#/mesh/access-rules");
  await expect(page.locator(".sh-content .ui-entity[data-kind='tag']").first()).toBeVisible({ timeout: 15_000 });
  // An operating system's mark arrives on demand; until then the chip shows the machine glyph tagged `data-os`.
  await expect(page.locator(".ui-entity svg[data-os]")).toHaveCount(0);

  const rows = await page.evaluate(() => {
    const originals = [...document.querySelectorAll<HTMLElement>(".sh-content .ui-entity")].slice(0, 8);
    const style = document.createElement("style");
    style.textContent = ".chip-check-own svg { width: 1.375rem; height: 1.375rem; }";
    document.head.append(style);
    const bench = document.createElement("div");
    bench.style.cssText = "position: fixed; inset: 0; z-index: 99999; padding: 16px; background: var(--bg)";
    const sentences: [string, string, string][] = [
      ["body", "font: var(--ui-type-body)", ""],
      ["title", "font: 600 15px/1.4 var(--font-ui)", ""],
      ["eyebrow", "", "ui-kv-group"],
      ["own-icons", "font: var(--ui-type-body)", "chip-check-own"],
    ];
    for (const [where, css, cls] of sentences) {
      const p = document.createElement("p");
      p.dataset.where = where;
      p.className = cls;
      p.style.cssText = `${css}; margin: 0 0 8px`;
      p.append("Sign in to ");
      for (const chip of originals) p.append(chip.cloneNode(true), " ");
      bench.append(p);
    }
    document.body.append(bench);
    const ui = getComputedStyle(document.documentElement).getPropertyValue("--font-ui").split(",")[0]!.trim();
    const canvas = document.createElement("canvas").getContext("2d")!;
    /** The baseline's y, from an empty box placed on it. */
    const baselineOf = (parent: Element): number => {
      const mark = document.createElement("span");
      mark.style.cssText = "display: inline-block; width: 0; height: 0; vertical-align: baseline";
      parent.append(mark);
      const y = mark.getBoundingClientRect().top;
      mark.remove();
      return y;
    };
    return [...originals, ...bench.querySelectorAll<HTMLElement>(".ui-entity")].map((chip): Row => {
      const name = chip.querySelector(".ui-entity-name")!;
      const icon = chip.firstElementChild!;
      const text = getComputedStyle(name);
      const sentence = getComputedStyle(chip.parentElement!);
      // Measured at 1000 px and scaled: the canvas rounds a glyph's bounds to whole pixels.
      canvas.font = `${text.fontWeight} 1000px ${text.fontFamily}`;
      const cap = canvas.measureText("H").actualBoundingBoxAscent * parseFloat(text.fontSize) / 1000;
      const baseline = baselineOf(name);
      let top: number, bottom: number, wide = 0;
      if (icon instanceof SVGSVGElement) {
        // The drawn part: the path's bounds inside the view box (plus the stroke's half-width), scaled to the box.
        const box = icon.getBoundingClientRect();
        const pad = parseFloat(getComputedStyle(icon).paddingTop) || 0;
        const view = icon.viewBox.baseVal;
        const drawn = icon.getBBox();
        const scale = (box.height - 2 * pad) / view.height;
        const half = icon.classList.contains("ui-entity-fill") ? 0 : 1;
        top = box.top + pad + (drawn.y - half - view.y) * scale;
        bottom = box.top + pad + (drawn.y + drawn.height + half - view.y) * scale;
        wide = (drawn.width + 2 * half) * scale;
      } else {
        // A person's initial is a capital of the same font on the same baseline.
        bottom = baselineOf(icon);
        top = bottom - cap;
      }
      return {
        where: (chip.closest("p") as HTMLElement | null)?.dataset.where ?? "rules", kind: chip.dataset.kind ?? "",
        family: text.fontFamily.split(",")[0]!.trim(), ui, weight: text.fontWeight, aroundWeight: sentence.fontWeight,
        size: text.fontSize, aroundSize: sentence.fontSize, transform: text.textTransform,
        inkOverCap: Math.round(Math.max(bottom - top, wide) / cap * 100) / 100, centreOff: Math.round(((top + bottom) / 2 - (baseline - cap / 2)) * 100) / 100,
      };
    });
  });

  expect(new Set(rows.map((row) => row.kind)).size, "the rules page draws more than one kind of chip").toBeGreaterThan(1);
  for (const row of rows) {
    const label = `${row.kind} chip in ${row.where}: ${JSON.stringify(row)}`;
    expect(row.family, label).toBe(row.ui);
    expect(row.weight, label).toBe(row.aroundWeight);
    expect(row.size, label).toBe(row.aroundSize);
    expect(row.transform, label).toBe("none");
    expect(Math.abs(row.inkOverCap - 1), label).toBeLessThanOrEqual(0.12);
    expect(Math.abs(row.centreOff), label).toBeLessThanOrEqual(0.5);
  }
});
