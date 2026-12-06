/**
 * Proves the terminal draws the Block Elements characters (U+2580-U+259F) as exact cell rectangles for every curated font (#691):
 * a font glyph is as wide as its advance, the cell is that width rounded, so a font such as Paper Mono (0.606 em, 8.48 px in a
 * 9 px cell) left hairline seams between cells. Here a solid-block region, half blocks and quadrants are read back from the canvas
 * at DPR 1 and 2 and must have no missing pixel. Box-drawing gaps are measured and logged (`BOX_GAPS`), not asserted: the font's
 * own box glyphs are kept where they meet.
 */
import { expect, test } from "playwright/test";
import { FONTS } from "../../../packages/ui/src/fonts";

/** The port of the test server; `TRACER_TEST_PORT`, default 4621. */
const port = Number(process.env.TRACER_TEST_PORT ?? "4621");
/** Where the pages under test are served. */
const baseURL = `http://localhost:${port}`;

/** The screen under test. Row 0 is a box top, rows 1-2 box sides, row 3 a box bottom; rows 4-5 solid blocks; row 6 upper then lower halves; row 7 quadrants; row 8 shades. */
const frame = [
  "┌" + "─".repeat(20) + "┐", "│" + " ".repeat(20) + "│", "│" + " ".repeat(20) + "│", "└" + "─".repeat(20) + "┘",
  "█".repeat(20), "█".repeat(20), "▀".repeat(10) + "▄".repeat(10), "▘▝▖▗▚▞▙▛▜▟".repeat(2), "░".repeat(6) + "▒".repeat(6) + "▓".repeat(6), "",
].join("\r\n");

for (const font of FONTS) for (const dpr of [1, 2]) {
  test(`${font.label}: block elements fill their cells at DPR ${dpr}`, async ({ browser }) => {
    test.setTimeout(120_000);
    const context = await browser.newContext({ baseURL, viewport: { width: 1000, height: 600 }, deviceScaleFactor: dpr });
    try {
      await context.request.post("/__mock/reset");
      await context.request.post("/__mock/open-terminal");
      const page = await context.newPage();
      await page.goto(`/?mock=1&theme=ink&bg=none&font=${font.id}`);
      await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.isConnected() === true), { timeout: 30_000 }).toBe(true);
      const { bytes } = await (await context.request.post("/__mock/text-output", { data: { text: frame } })).json() as { bytes: number };
      await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.rendererMetrics()?.outputSequence), { timeout: 30_000 }).toBe(String(bytes));
      await page.evaluate(() => window.__tracerTestDouble?.freezeCursorForTest());
      // sleep: the frozen cursor repaints once; there is no event for "the canvas has settled" to wait on.
      await page.waitForTimeout(100);
      const r = await page.evaluate(() => {
        const canvas = document.querySelector<HTMLCanvasElement>("#terminal-host canvas")!;
        const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
        const m = window.__tracerTestDouble!.rendererMetrics()!;
        const cw = canvas.width / (m.cols * m.cellWidth) * m.cellWidth, ch = canvas.height / (m.rows * m.cellHeight) * m.cellHeight;
        const bg = ctx.getImageData(canvas.width - 3, canvas.height - 3, 1, 1).data;
        // The foreground is the colour of a pixel in the middle of a solid block.
        const fg = ctx.getImageData(Math.round(cw * 3), Math.round(ch * 4.5), 1, 1).data;
        const dist = (d: Uint8ClampedArray | number[], c: Uint8ClampedArray | number[]): number => Math.abs(d[0]! - c[0]!) + Math.abs(d[1]! - c[1]!) + Math.abs(d[2]! - c[2]!);
        const at = (x: number, y: number): Uint8ClampedArray => ctx.getImageData(Math.round(x), Math.round(y), 1, 1).data;
        const solid = (x: number, y: number): boolean => dist(at(x, y), fg) <= 12;
        const empty = (x: number, y: number): boolean => dist(at(x, y), bg) <= 12;
        const x0 = (c: number): number => Math.round(c * cw), y0 = (rw: number): number => Math.round(rw * ch);
        // Counts pixels in [c0,c1) x [r0,r1) (cell units) that fail `ok`.
        const region = (c0: number, r0: number, c1: number, r1: number, ok: (x: number, y: number) => boolean): number => {
          let bad = 0;
          for (let y = y0(r0); y < y0(r1); y += 1) for (let x = x0(c0); x < x0(c1); x += 1) if (!ok(x, y)) bad += 1;
          return bad;
        };
        const full = region(0, 4, 20, 6, solid);
        const upper = region(0, 6, 10, 6.5, solid) + region(0, 6.5, 10, 7, empty);
        const lower = region(10, 6, 20, 6.5, empty) + region(10, 6.5, 20, 7, solid);
        // Quadrants in cell order: UL UR LL LR bits for ▘▝▖▗▚▞▙▛▜▟.
        const masks = [[1, 0, 0, 0], [0, 1, 0, 0], [0, 0, 1, 0], [0, 0, 0, 1], [1, 0, 0, 1], [0, 1, 1, 0], [1, 0, 1, 1], [1, 1, 1, 0], [1, 1, 0, 1], [0, 1, 1, 1]];
        let quadrants = 0;
        for (let i = 0; i < 20; i += 1) {
          const [ul, ur, ll, lr] = masks[i % 10]!;
          for (const [on, cA, rA] of [[ul, 0, 0], [ur, 0.5, 0], [ll, 0, 0.5], [lr, 0.5, 0.5]] as const) {
            quadrants += region(i + cA, 7 + rA, i + cA + 0.5, 7 + rA + 0.5, on ? solid : empty);
          }
        }
        // Shades: the mean of one cell's pixels sits near 25, 50 and 75 percent of the way from background to foreground.
        const shade = (c: number): number => {
          let sum = 0, n = 0;
          for (let y = y0(8); y < y0(9); y += 1) for (let x = x0(c); x < x0(c + 1); x += 1) { sum += dist(at(x, y), bg); n += 1; }
          return sum / n / dist(fg, bg);
        };
        // Box lines, logged only: the stroke row of the top edge and the stroke column of the side must be inked all along.
        const inked = (x: number, y: number): boolean => dist(at(x, y), bg) > 30;
        let strokeY = 0, best = -1;
        for (let y = 0; y < ch; y += 1) { let n = 0; for (let x = 0; x < cw; x += 1) if (inked(5 * cw + x, y)) n += 1; if (n > best) { best = n; strokeY = y; } }
        let boxH = 0;
        for (let x = Math.ceil(cw); x < Math.floor(21 * cw); x += 1) if (!inked(x, strokeY)) boxH += 1;
        let strokeX = 0; best = -1;
        for (let x = 0; x < cw; x += 1) { let n = 0; for (let y = ch; y < 2 * ch; y += 1) if (inked(x, y)) n += 1; if (n > best) { best = n; strokeX = x; } }
        let boxV = 0;
        for (let y = Math.ceil(ch); y < Math.floor(3 * ch); y += 1) if (!inked(strokeX, y)) boxV += 1;
        return { full, upper, lower, quadrants, shades: [shade(2), shade(8), shade(14)], boxH, boxV, cw, ch };
      });
      console.log(`BLOCKS ${JSON.stringify({ font: font.id, dpr, ...r })}`);
      console.log(`BOX_GAPS ${JSON.stringify({ font: font.id, dpr, boxH: r.boxH, boxV: r.boxV })}`);
      expect(r.full, "solid blocks").toBe(0);
      expect(r.upper, "upper half block").toBe(0);
      expect(r.lower, "lower half block").toBe(0);
      expect(r.quadrants, "quadrant blocks").toBe(0);
      expect(r.shades[0]).toBeCloseTo(0.25, 1);
      expect(r.shades[1]).toBeCloseTo(0.5, 1);
      expect(r.shades[2]).toBeCloseTo(0.75, 1);
    } finally {
      await context.close();
    }
  });
}
