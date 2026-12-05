// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What coding ligatures cost the terminal (#691, J1854). For several fonts, with the account switch on and off, in the same page:
 *
 *  - the time of one full redraw of a screen of code-like text and of a full-screen TUI screen (box lines, colours, bars), as the
 *    renderer's own `benchmarkFullRedraw` measures it (median and 95th percentile of 100 draws);
 *  - the frame times of five seconds of scrolling output (a `requestAnimationFrame` sampler: median, 95th percentile, longest, and how many
 *    frames took more than 20 ms).
 *
 * Tagged `@perf`: the numbers mean something only on a quiet machine, so shared hosts leave it out (`TRACER_PERF=1` runs it).
 */
import { expect, test } from "playwright/test";

/** The port of the test server, as the playwright config reads it. */
const port = Number(process.env.TRACER_TEST_PORT ?? "4621");
/** The address the specs open. */
const baseURL = `http://localhost:${port}`;
/** The fonts measured: equal advance and cell (Maple, Fira), different from it (Cascadia, Lilex), glyph by glyph (Monaspace Neon), no ligatures (Geist). */
const FONTS = ["maple-mono-nf", "fira-code", "cascadia-code", "lilex", "monaspace-neon", "geist-mono"];

/** One screen of code, a line per row: every ligature shape appears several times per row. */
const codeLine = (n: number): string => `\u001b[3${1 + (n % 6)}mfn row${n}(a: &T) -> Result<U, E> { if a.x != b.y && a.z === 0 { return Ok(a => a.map(|v| v >= 1 || v <= 9)) } }\u001b[0m`;
/** A TUI screen: box lines, a coloured status row, a bar made of blocks, and a few `->` and `::`. */
const tuiLine = (n: number): string => `\u001b[44m ${n % 2 ? "│" : "║"} \u001b[0m \u001b[32m████████\u001b[90m░░░░░░░░\u001b[0m  cpu::${n} -> ${(n * 7) % 100}% | mem != ${(n * 3) % 100}% ──────────────────────────`;

/** The median and the 95th percentile of the samples. */
const percentile = (samples: number[], p: number): number => samples.slice().sort((a, b) => a - b)[Math.min(samples.length - 1, Math.floor(samples.length * p))]!;

for (const id of FONTS) {
  test(`@perf ${id}: full redraw and scroll cost with ligatures on and off`, async ({ browser, browserName }) => {
    test.setTimeout(180_000);
    const context = await browser.newContext({ baseURL, viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 2 });
    try {
      await context.request.post("/__mock/reset");
      await context.request.post("/__mock/open-terminal");
      const page = await context.newPage();
      await page.goto(`/?mock=1&theme=ink&bg=none&font=${id}`);
      await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.isConnected() === true), { timeout: 30_000 }).toBe(true);
      // The mock accepts one `text-output` per session, so the screens are written straight into the page's terminal (the same engine path).
      const send = (text: string): Promise<void> => page.evaluate((t) => window.__tracerTestDouble!.writeText(t), text);
      const redraw = async (on: boolean): Promise<{ p50: number; p95: number }> => {
        await page.evaluate((v) => window.__tracerTestDouble?.setLigatures(v), on);
        // sleep: the terminal paints on the next frames; the bench has no event for a finished paint, and the pause is the measured cadence
        await page.waitForTimeout(100);
        const samples = (await page.evaluate(() => window.__tracerTestDouble?.benchmarkFullRedraw(100)))!;
        return { p50: +percentile(samples, 0.5).toFixed(3), p95: +percentile(samples, 0.95).toFixed(3) };
      };
      // Two screens, one after the other: code first, then the TUI (the benchmark redraws whatever is on screen).
      const rows = 50;
      await send(Array.from({ length: rows }, (_, n) => codeLine(n)).join("\r\n"));
      const code = { off: await redraw(false), on: await redraw(true) };
      await send(`\u001b[2J\u001b[H${Array.from({ length: rows }, (_, n) => tuiLine(n)).join("\r\n")}`);
      const tui = { off: await redraw(false), on: await redraw(true) };
      // Five seconds of scrolling: a burst of code lines every 100 ms, the renderer drawing at its own rate, frames sampled from rAF.
      const scroll = async (on: boolean) => {
        await page.evaluate((v) => window.__tracerTestDouble?.setLigatures(v), on);
        await page.evaluate(() => {
          const w = window as unknown as { __frames: number[]; __sampler: number };
          // A new sampler ends the old one (it checks its own number), so two runs never count the same frame twice.
          w.__frames = []; const mine = (w.__sampler = (w.__sampler ?? 0) + 1);
          let last = performance.now();
          const tick = (now: number): void => { w.__frames.push(now - last); last = now; if (w.__sampler === mine) requestAnimationFrame(tick); };
          requestAnimationFrame(tick);
        });
        // sleep: the terminal paints on the next frames; the bench has no event for a finished paint, and the pause is the measured cadence
        for (let i = 0; i < 50; i += 1) { await send(`${Array.from({ length: 5 }, (_, n) => codeLine(i * 5 + n)).join("\r\n")}\r\n`); await page.waitForTimeout(100); }
        const frames = await page.evaluate(() => { const w = window as unknown as { __frames: number[]; __sampler: number }; w.__sampler += 1; return w.__frames.slice(2); });
        return { frames: frames.length, p50: +percentile(frames, 0.5).toFixed(2), p95: +percentile(frames, 0.95).toFixed(2), max: +Math.max(...frames).toFixed(2), over20ms: frames.filter((f) => f > 20).length };
      };
      const scrolled = { off: await scroll(false), on: await scroll(true) };
      console.log(`LIGATURE_BENCH ${JSON.stringify({ font: id, code, tui, scrolled })}`);
      // A full redraw of a screen dense with ligature words may cost at most 1 ms more in Chromium (1.5 in Safari); a TUI screen 1 ms more (Safari times in whole
      // milliseconds, so "1 ms more" is allowed to be exactly 1); the frame time while scrolling may not grow beyond VM noise (5 ms: p95 of 17 ms frames moved by 4 ms between two runs of the same code). The count of
      // frames over 20 ms is printed but not asserted: on a virtual machine it swings by 10 between two runs of the same code (a font
      // with no ligatures, which takes the identical path, measured 6 and 16).
      // Chromium times to a tenth of a millisecond on a quiet host, so it gets the tight limits (measured +0.5 ms on a code screen, equal scroll).
      const exact = browserName === "chromium";
      expect(code.on.p50).toBeLessThan(code.off.p50 + (exact ? 1.0 : 1.5));
      expect(tui.on.p50).toBeLessThanOrEqual(tui.off.p50 + 1);
      expect(scrolled.on.p95).toBeLessThanOrEqual(scrolled.off.p95 + (exact ? 2 : 5));
    } finally {
      await context.close();
    }
  });
}
