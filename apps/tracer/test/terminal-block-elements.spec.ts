/**
 * Proves the terminal draws every Block Elements character (U+2580-U+259F, all 32) as exact cell rectangles for every curated font (#691).
 * A font glyph is as wide as its advance, the cell is that width rounded, so a font such as Paper Mono (0.606 em, 8.48 px in a 9 px cell)
 * left hairline seams between cells. Here each character is read back from the canvas and compared pixel by pixel with the rectangles
 * the Unicode names describe (edges snapped to device pixels, as the renderer does), at DPR 1, 1.5, 2 and 3. Inverse, faint and selected
 * cells are checked too, because each takes its colour by a different route. A box-drawing gap measurement is logged (`BOX_GAPS`), not
 * asserted: the font's own box glyphs are kept where they meet.
 */
import { expect, test } from "playwright/test";
import { FONTS } from "../../../packages/ui/src/fonts";

/** The port of the test server; `TRACER_TEST_PORT`, default 4621. */
const port = Number(process.env.TRACER_TEST_PORT ?? "4621");
/** Where the pages under test are served. */
const baseURL = `http://localhost:${port}`;
/** The device pixel ratios tried: a plain one, a fractional one, the common retina one and the phone's. */
const DPRS = [1, 1.5, 2, 3];

/** All 32 block characters, U+2580 to U+259F. */
const ALL = Array.from({ length: 32 }, (_, i) => String.fromCodePoint(0x2580 + i)).join("");
/** Truecolour SGR: red foreground on blue background. */
const RED_ON_BLUE = "\u001b[38;2;255;0;0;48;2;0;0;255m";
/**
 * The screen under test. Row 0 holds all 32 characters; rows 1-2 solid blocks (neighbouring rows must meet); row 3 inverse red-on-blue
 * "█▀▄▌▐"; row 4 faint red "█░▒"; row 5 "█▀▌▐░" then spaces, to be selected by the mouse; rows 6-9 a box (logged only).
 */
const frame = [
  ALL, "█".repeat(32), "█".repeat(32),
  `${RED_ON_BLUE}\u001b[7m█▀▄▌▐\u001b[0m`,
  "\u001b[2;38;2;255;0;0m█░▒\u001b[0m",
  "█▀▌▐░      ",
  "┌" + "─".repeat(20) + "┐", "│" + " ".repeat(20) + "│", "│" + " ".repeat(20) + "│", "└" + "─".repeat(20) + "┘", "",
].join("\r\n");

for (const font of FONTS) for (const dpr of DPRS) {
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
      // Select cells 0-6 of row 5 with the mouse, the way a person does.
      const geometry = await page.evaluate(() => {
        const box = document.querySelector<HTMLCanvasElement>("#terminal-host canvas")!.getBoundingClientRect();
        const m = window.__tracerTestDouble!.rendererMetrics()!;
        return { left: box.left, top: box.top, cw: m.cellWidth, ch: m.cellHeight };
      });
      const y = geometry.top + 5.5 * geometry.ch;
      await page.mouse.move(geometry.left + 0.2 * geometry.cw, y);
      await page.mouse.down();
      await page.mouse.move(geometry.left + 3 * geometry.cw, y, { steps: 4 });
      await page.mouse.move(geometry.left + 6.8 * geometry.cw, y, { steps: 4 });
      await page.mouse.up();
      // Two animation frames: the selection and the frozen cursor have both been painted once the second one runs.
      await page.evaluate(() => new Promise<void>((done) => requestAnimationFrame(() => requestAnimationFrame(() => done()))));
      const r = await page.evaluate((all) => {
        const canvas = document.querySelector<HTMLCanvasElement>("#terminal-host canvas")!;
        const ctx = canvas.getContext("2d", { willReadFrequently: true })!;
        const m = window.__tracerTestDouble!.rendererMetrics()!;
        const dpr = window.devicePixelRatio;
        // Cell size in device pixels (the renderer keeps it a whole number of them).
        const cw = m.cellWidth * dpr, ch = m.cellHeight * dpr;
        type Rgb = [number, number, number];
        const pixel = (x: number, yy: number): Rgb => { const d = ctx.getImageData(Math.round(x), Math.round(yy), 1, 1).data; return [d[0]!, d[1]!, d[2]!]; };
        const dist = (a: Rgb, b: Rgb): number => Math.abs(a[0] - b[0]) + Math.abs(a[1] - b[1]) + Math.abs(a[2] - b[2]);
        const mix = (bg: Rgb, fg: Rgb, a: number): Rgb => [0, 1, 2].map((i) => bg[i]! + a * (fg[i]! - bg[i]!)) as Rgb;
        type Rect = [number, number, number, number];
        // The rectangles each character fills, as fractions of the cell, written from the Unicode names (not from the renderer).
        const shapeOf = (cp: number): { rects: Rect[]; alpha: number } => {
          const full: Rect = [0, 0, 1, 1];
          if (cp === 0x2580) return { rects: [[0, 0, 1, 0.5]], alpha: 1 };
          if (cp <= 0x2588) return { rects: [[0, 1 - (cp - 0x2580) / 8, 1, 1]], alpha: 1 };
          if (cp <= 0x258f) return { rects: [[0, 0, (0x2590 - cp) / 8, 1]], alpha: 1 };
          if (cp === 0x2590) return { rects: [[0.5, 0, 1, 1]], alpha: 1 };
          if (cp <= 0x2593) return { rects: [full], alpha: (cp - 0x2590) / 4 };
          if (cp === 0x2594) return { rects: [[0, 0, 1, 1 / 8]], alpha: 1 };
          if (cp === 0x2595) return { rects: [[7 / 8, 0, 1, 1]], alpha: 1 };
          const UL: Rect = [0, 0, 0.5, 0.5], UR: Rect = [0.5, 0, 1, 0.5], LL: Rect = [0, 0.5, 0.5, 1], LR: Rect = [0.5, 0.5, 1, 1];
          const quadrants: Record<number, Rect[]> = {
            0x2596: [LL], 0x2597: [LR], 0x2598: [UL], 0x2599: [UL, LL, LR], 0x259a: [UL, LR],
            0x259b: [UL, UR, LL], 0x259c: [UL, UR, LR], 0x259d: [UR], 0x259e: [UR, LL], 0x259f: [UR, LL, LR],
          };
          return { rects: quadrants[cp]!, alpha: 1 };
        };
        // Pixels of cell (col, row) that differ from what the shape, the foreground and the background say they should be.
        const wrong = (col: number, row: number, cp: number, fg: Rgb, bg: Rgb, alphaScale = 1): number => {
          const { rects, alpha } = shapeOf(cp);
          const left = Math.round(col * cw), right = Math.round((col + 1) * cw), top = Math.round(row * ch), bottom = Math.round((row + 1) * ch);
          const data = ctx.getImageData(left, top, right - left, bottom - top).data;
          // An edge at exactly half a device pixel may round either way (the renderer and this page use different float steps), so the one
          // pixel row or column it could land on is not judged; the edge itself is still one number shared by both rectangles of a cell.
          const edge = (origin: number, size: number, f: number): [number, number] => {
            const exact = origin * size + f * size;
            return [Math.floor(exact + 1e-6), Math.ceil(exact - 1e-6)];
          };
          const inked = mix(bg, fg, alpha * alphaScale);
          let bad = 0;
          for (let py = top; py < bottom; py += 1) for (let px = left; px < right; px += 1) {
            let inside = false, outside = true;
            for (const [x0, y0, x1, y1] of rects) {
              const [xl0, xh0] = edge(col, cw, x0), [xl1, xh1] = edge(col, cw, x1), [yl0, yh0] = edge(row, ch, y0), [yl1, yh1] = edge(row, ch, y1);
              if (px >= xh0 && px < xl1 && py >= yh0 && py < yl1) inside = true;
              if (px >= xl0 && px < xh1 && py >= yl0 && py < yh1) outside = false;
            }
            if (!inside && !outside) continue;
            const o = ((py - top) * (right - left) + (px - left)) * 4;
            const got: Rgb = [data[o]!, data[o + 1]!, data[o + 2]!];
            if (dist(got, inside ? inked : bg) > 3) bad += 1;
          }
          return bad;
        };
        const cellMid = (col: number, row: number): [number, number] => [(col + 0.5) * cw, (row + 0.5) * ch];
        const bg = pixel(canvas.width - 3, canvas.height - 3);
        const fg = pixel(...cellMid(3, 1));
        const codes = [...all].map((c) => c.codePointAt(0)!);
        const perChar: Record<string, number> = {};
        codes.forEach((cp, col) => { const bad = wrong(col, 0, cp, fg, bg); if (bad > 0) perChar[cp.toString(16)] = bad; });
        let solid = 0;
        for (const row of [1, 2]) for (let col = 0; col < 32; col += 1) solid += wrong(col, row, 0x2588, fg, bg);
        // Inverse red-on-blue: the drawn part is the cell's blue, the rest its red.
        const red: Rgb = [255, 0, 0], blue: Rgb = [0, 0, 255];
        let inverse = 0;
        [0x2588, 0x2580, 0x2584, 0x258c, 0x2590].forEach((cp, col) => { inverse += wrong(col, 3, cp, blue, red); });
        // Faint red: half the foreground over the background; the light shade is a quarter of that.
        const faint = wrong(0, 4, 0x2588, red, bg, 0.5) + wrong(1, 4, 0x2591, red, bg, 0.5) + wrong(2, 4, 0x2592, red, bg, 0.5);
        // Selected: the selection's own foreground on its own background, read from the selected "█" and a selected space.
        const selFg = pixel(...cellMid(0, 5)), selBg = pixel(...cellMid(6, 5));
        let selected = selFg[0] === selBg[0] && selFg[1] === selBg[1] && selFg[2] === selBg[2] ? 1_000_000 : 0;
        [0x2588, 0x2580, 0x258c, 0x2590, 0x2591].forEach((cp, col) => { selected += wrong(col, 5, cp, selFg, selBg); });
        // Box lines, logged only: the stroke row of the top edge and the stroke column of the side must be inked all along.
        const inkedAt = (x: number, yy: number): boolean => dist(pixel(x, yy), bg) > 30;
        const topEdge = 6 * ch;
        let strokeY = 0, best = -1;
        for (let yy = 0; yy < ch; yy += 1) { let n = 0; for (let x = 0; x < cw; x += 1) if (inkedAt(5 * cw + x, topEdge + yy)) n += 1; if (n > best) { best = n; strokeY = yy; } }
        let boxH = 0;
        for (let x = Math.ceil(cw); x < Math.floor(21 * cw); x += 1) if (!inkedAt(x, topEdge + strokeY)) boxH += 1;
        let strokeX = 0; best = -1;
        for (let x = 0; x < cw; x += 1) { let n = 0; for (let yy = 7 * ch; yy < 8 * ch; yy += 1) if (inkedAt(x, yy)) n += 1; if (n > best) { best = n; strokeX = x; } }
        let boxV = 0;
        for (let yy = Math.ceil(7 * ch); yy < Math.floor(9 * ch); yy += 1) if (!inkedAt(strokeX, yy)) boxV += 1;
        return { perChar, solid, inverse, faint, selected, boxH, boxV, cw, ch };
      }, ALL);
      console.log(`BLOCKS ${JSON.stringify({ font: font.id, dpr, ...r })}`);
      console.log(`BOX_GAPS ${JSON.stringify({ font: font.id, dpr, boxH: r.boxH, boxV: r.boxV })}`);
      expect(r.perChar, "wrong pixels per character (code point in hex)").toEqual({});
      expect(r.solid, "solid blocks in neighbouring rows").toBe(0);
      expect(r.inverse, "inverse cells").toBe(0);
      expect(r.faint, "faint cells").toBe(0);
      expect(r.selected, "selected cells").toBe(0);
    } finally {
      await context.close();
    }
  });
}
