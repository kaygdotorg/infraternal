// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Entity chips match the sentence they sit in (#580, TASTE "Chips match their text"). The chips the access rules draw
 * are measured where they are, then copied into four other sentences: body text, a bold title, an upper-case eyebrow
 * heading, and a container that sizes its own icons (`.x svg { width: 22px }`, as the sign-in card does). In every one:
 * - the chip writes in the Interface font, at the size and weight of the sentence, and never upper-cases a name;
 * - its icon is drawn as big as the sentence's capitals: its longer side, height or width, is one cap height (within
 *   12 %), so a wide mark is as big as a tall one;
 * - a glyph's drawn centre is within half a pixel of the pill's centre (TASTE "A chip's glyph is centred on the pill by
 *   its ink.", #863); a person's initial, a letter of the sentence's font, stays on the baseline;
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

test("every chip's icon is cap-height and centred, and its text uses the sentence's font", async ({ page }) => {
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
      let top: number, bottom: number, wide = 0, centre: number;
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
        const pill = chip.getBoundingClientRect();
        centre = pill.top + pill.height / 2;
      } else {
        // A person's initial is a capital of the same font on the same baseline.
        bottom = baselineOf(icon);
        top = bottom - cap;
        centre = baseline - cap / 2;
      }
      return {
        where: (chip.closest("p") as HTMLElement | null)?.dataset.where ?? "rules", kind: chip.dataset.kind ?? "",
        family: text.fontFamily.split(",")[0]!.trim(), ui, weight: text.fontWeight, aroundWeight: sentence.fontWeight,
        size: text.fontSize, aroundSize: sentence.fontSize, transform: text.textTransform,
        inkOverCap: Math.round(Math.max(bottom - top, wide) / cap * 100) / 100, centreOff: Math.round(((top + bottom) / 2 - centre) * 100) / 100,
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

/**
 * The glyph's ink, read from pixels, has as much room above it as below it inside the pill (#863, TASTE "A chip's glyph
 * is centred on the pill by its ink."). Layout boxes are not enough here: a mark's box and its drawn part differ, and the
 * owner judged the ink. Each chip is shot three times, all with the name hidden: with the glyph, without it, and
 * without it on no pill. The pixels that change between the first two are the glyph's ink, and between the last two the
 * pill's. The glyph's search stays inside its own box (an SVG
 * paints nothing outside it) and one device pixel inside the pill: the pill's anti-aliased edge, its round ends
 * included, can differ by a shade between shots. Before the fix the ink sat 1 px high in a 13 px chip
 * (3 px above, 5 below). The check allows half a device pixel, and never less than a quarter of a CSS pixel: an ink of
 * an odd number of device pixels in a pill of an even number cannot split more evenly than that.
 */
for (const theme of ["ink", "paper"] as const) {
  test(`a chip's glyph ink is centred on its pill (${theme})`, async ({ page }) => {
    await page.setViewportSize({ width: 1440, height: 900 });
    await page.request.post("/__mock/reset");
    await page.request.post("/__mock/mesh", { data: { grants: [{ id: "g1", from: "build-01", to: "nix-cache" }, { id: "g2", from: "tag:ci", to: "studio-mac" }], rules: true } });
    await page.addInitScript(() => localStorage.setItem("tracer.app-shell", "on"));
    await page.goto(`/?mock=1&proto=product&fresh=1&theme=${theme}#/mesh/access-rules`);
    await expect(page.locator(".sh-content .ui-entity[data-kind='tag']").first()).toBeVisible({ timeout: 15_000 });
    await expect(page.locator(".ui-entity svg[data-os]")).toHaveCount(0);
    await page.evaluate(() => document.fonts.ready);
    await page.mouse.move(1430, 890);
    const dpr = await page.evaluate(() => devicePixelRatio);
    const chips = await page.evaluate(() => [...document.querySelectorAll<HTMLElement>(".sh-content .ui-entity")].filter((chip) => chip.querySelector("svg.ui-entity-glyph")).slice(0, 4).map((chip) => {
      const r = chip.getBoundingClientRect();
      const x = Math.floor(r.left) - 3, y = Math.floor(r.top) - 3;
      const g = chip.querySelector("svg")!.getBoundingClientRect();
      return { kind: chip.dataset.kind ?? "", name: chip.textContent?.trim() ?? "", clip: { x, y, width: Math.ceil(r.right) + 3 - x, height: Math.ceil(r.bottom) + 3 - y }, glyph: [g.left - x, g.top - y, g.right - x, g.bottom - y] };
    }));
    expect(chips.length, "the rules page draws chips with glyphs").toBeGreaterThan(1);
    const hideName = ".ui-entity-name { color: transparent !important; }";
    // Painted transparent rather than hidden: `visibility: hidden` can change how the chip around it is painted.
    const hideGlyph = ".ui-entity > svg.ui-entity-glyph, .ui-entity > svg.ui-entity-glyph * { fill: transparent !important; stroke: transparent !important; }";
    const hidePill = ".ui-entity { background: transparent !important; box-shadow: none !important; }";
    /** Each chip's picture with the given parts hidden, as a data URL. */
    const shoot = async (css: string): Promise<string[]> => {
      const tag = await page.addStyleTag({ content: css });
      await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
      const shots: string[] = [];
      for (const chip of chips) {
        // A frame right after a style change can still be mid-repaint: take the picture until two in a row are the same.
        let last = await page.screenshot({ clip: chip.clip, animations: "disabled" });
        let stable = false;
        for (let tries = 0; tries < 20 && !stable; tries++) {
          const next = await page.screenshot({ clip: chip.clip, animations: "disabled" });
          stable = next.equals(last);
          last = next;
        }
        expect(stable, `two matching frames of the ${chip.kind} chip "${chip.name}"`).toBe(true);
        shots.push(`data:image/png;base64,${last.toString("base64")}`);
      }
      await tag.evaluate((node) => (node as Element).remove());
      return shots;
    };
    const [glyphOnly, empty, bare] = [await shoot(hideName), await shoot(hideName + hideGlyph), await shoot(hideName + hideGlyph + hidePill)];
    for (const [index, chip] of chips.entries()) {
      const offsets = await page.evaluate(async ({ a, b, c, glyph, dpr }) => {
        const pixels = async (src: string) => {
          const image = await createImageBitmap(await (await fetch(src)).blob());
          const canvas = new OffscreenCanvas(image.width, image.height);
          const context = canvas.getContext("2d")!;
          context.drawImage(image, 0, 0);
          return context.getImageData(0, 0, image.width, image.height);
        };
        /** The box of pixels that differ by more than a faint shade between two shots, inside `area` (device pixels). */
        const ink = (p: ImageData, q: ImageData, area = [0, 0, p.width, p.height]) => {
          let x0 = Infinity, y0 = Infinity, x1 = -Infinity, y1 = -Infinity;
          for (let y = Math.max(0, area[1]!); y < Math.min(p.height, area[3]!); y++) {
            for (let x = Math.max(0, area[0]!); x < Math.min(p.width, area[2]!); x++) {
              const k = (y * p.width + x) * 4;
              if (Math.max(Math.abs(p.data[k]! - q.data[k]!), Math.abs(p.data[k + 1]! - q.data[k + 1]!), Math.abs(p.data[k + 2]! - q.data[k + 2]!)) > 24) {
                x0 = Math.min(x0, x); y0 = Math.min(y0, y); x1 = Math.max(x1, x + 1); y1 = Math.max(y1, y + 1);
              }
            }
          }
          return { x0, y0, x1, y1 };
        };
        const [withGlyph, withPill, nothing] = [await pixels(a), await pixels(b), await pixels(c)];
        const pill = ink(withPill, nothing);
        const box = glyph.map((v, k) => k < 2 ? Math.floor(v * dpr) : Math.ceil(v * dpr));
        const area = [Math.max(box[0]!, pill.x0 + 1), Math.max(box[1]!, pill.y0 + 1), Math.min(box[2]!, pill.x1 - 1), Math.min(box[3]!, pill.y1 - 1)];
        const mark = ink(withGlyph, withPill, area);
        return { above: (mark.y0 - pill.y0) / dpr, below: (pill.y1 - mark.y1) / dpr, off: ((mark.y0 + mark.y1) / 2 - (pill.y0 + pill.y1) / 2) / dpr, inkHeight: (mark.y1 - mark.y0) / dpr };
      }, { a: glyphOnly[index]!, b: empty[index]!, c: bare[index]!, glyph: chip.glyph, dpr });
      const label = `${theme} ${chip.kind} chip "${chip.name}": ${JSON.stringify(offsets)}`;
      expect(offsets.inkHeight, label).toBeGreaterThan(4);
      expect(Math.abs(offsets.off), label).toBeLessThanOrEqual(Math.max(0.25, 0.5 / dpr));
    }
  });
}
