// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Proves coding ligatures in the terminal (#691, J1854).
 *
 * 1. Per font, in a real browser: does the shipped subset form `->`, `=>`, `!=` or `===` as ligatures? The result must equal the
 *    `ligatures` flag in the font registry, so the font list never promises a shape the subset lost, and no font that has them is left out.
 * 2. In the real terminal: with the switch on a ligature font draws those words differently than with it off, a long line still ends on its
 *    cell (the cursor sits right after it and nothing is inked past it), and a font without ligatures draws the same either way.
 */
import { expect, test } from "playwright/test";
import { FONTS } from "../../../packages/ui/src/fonts";
import { tracerEvidencePath } from "./evidence-path";

/** The port of the test server, as the playwright config reads it. */
const port = Number(process.env.TRACER_TEST_PORT ?? "4621");
/** The address the specs open. */
const baseURL = `http://localhost:${port}`;
/** The shapes the owner named, in the order they are reported. */
const CORE = ["->", "=>", "!=", "==="] as const;
/** More shapes, reported only: they say how rich a font's set is. */
const MORE = ["<=", ">=", "==", "<-", "|>", "::", "www", "&&", "||", "...", "//", "/*", "<!--", "0xFF"] as const;

for (const font of FONTS) {
  test(`${font.label}: the registry says ${font.ligatures ? "it has" : "it has no"} coding ligatures, and the subset agrees`, async ({ page }) => {
    await page.goto(`${baseURL}/health`);
    const faces = font.faces.filter((face) => face.style === "normal").map((face) => `@font-face{font-family:Probe;font-weight:${face.weight};src:url(${baseURL}/fonts/${face.file})}`).join("");
    await page.setContent(`<style>${faces}</style><canvas id=c></canvas>`);
    await page.evaluate(() => document.fonts.load("14px Probe"));
    const found = await page.evaluate(({ core, more }) => {
      const canvas = document.getElementById("c") as HTMLCanvasElement;
      canvas.width = 200; canvas.height = 40;
      const context = canvas.getContext("2d", { willReadFrequently: true })!;
      context.font = "20px Probe";
      const draw = (text: string, rendering: CanvasTextRendering): Uint8ClampedArray => {
        context.clearRect(0, 0, 200, 40);
        context.textRendering = rendering;
        context.fillText(text, 4, 28);
        return context.getImageData(0, 0, 200, 40).data.slice();
      };
      const differs = (a: Uint8ClampedArray, b: Uint8ClampedArray): number => { let n = 0; for (let i = 3; i < a.length; i += 4) if (Math.abs(a[i]! - b[i]!) > 40) n += 1; return n; };
      const probe = (text: string): number => differs(draw(text, "auto"), draw(text, "optimizeSpeed"));
      return { core: Object.fromEntries(core.map((t) => [t, probe(t)])), more: Object.fromEntries(more.map((t) => [t, probe(t)])) };
    }, { core: [...CORE], more: [...MORE] });
    const formed = CORE.filter((t) => found.core[t]! > 4);
    console.log(`LIGATURE_FONT ${JSON.stringify({ font: font.id, formed, core: found.core, more: found.more })}`);
    expect(formed.length > 0, `${font.id} forms ${formed.join(" ") || "none"}`).toBe(font.ligatures === true);
  });
}

/** Text with every shape, then plain words, then a last "M": the cursor must sit right after it. */
const LINE = `${"=> -> != === <= >= dev@host:~/infraternal$ 0123456789 ".repeat(3)}`.slice(0, 85) + "M";

/** Writes `text` to the mock terminal and waits until the terminal has drawn it. */
async function write(page: import("playwright/test").Page, text: string): Promise<void> {
  const { bytes } = await (await page.context().request.post("/__mock/text-output", { data: { text } })).json() as { bytes: number };
  await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.rendererMetrics()?.outputSequence), { timeout: 15_000 }).toBe(String(bytes));
  await page.evaluate(() => window.__tracerTestDouble?.freezeCursorForTest());
}

/** Flips the account switch (the terminal redraws at once) and returns the canvas pixels plus where the cursor and the last ink are. */
async function drawn(page: import("playwright/test").Page, ligatures: boolean) {
  await page.evaluate((on) => window.__tracerTestDouble?.setLigatures(on), ligatures);
  // sleep: the canvas repaints on the next frame after the switch or the write; no event marks the paint
  await page.waitForTimeout(80);
  return page.evaluate(() => {
    const canvas = document.querySelector<HTMLCanvasElement>("#terminal-host canvas")!;
    const context = canvas.getContext("2d", { willReadFrequently: true })!;
    const metrics = window.__tracerTestDouble!.rendererMetrics()!;
    const scaleX = canvas.width / (metrics.cols * metrics.cellWidth);
    const cellWidth = metrics.cellWidth * scaleX;
    const cellHeight = Math.ceil(metrics.cellHeight * (canvas.height / (metrics.rows * metrics.cellHeight)));
    const cursorLeft = Math.round(metrics.renderCursorX * cellWidth);
    const row = context.getImageData(0, 0, canvas.width, cellHeight).data;
    const accent = [0x3d, 0x63, 0xdd];
    let lastInk = -1, inkAfter = 0;
    for (let x = 0; x < canvas.width; x += 1) for (let y = 0; y < cellHeight; y += 1) {
      const o = (y * canvas.width + x) * 4;
      const isAccent = row[o] === accent[0] && row[o + 1] === accent[1] && row[o + 2] === accent[2];
      if (!isAccent && row[o]! + row[o + 1]! + row[o + 2]! < 3 * 255 - 240) { if (x < cursorLeft) lastInk = Math.max(lastInk, x); else if (x >= cursorLeft + 2 * devicePixelRatio) inkAfter += 1; }
    }
    return { cursorX: metrics.cursorX, cursorLeft, lastInk, inkAfter, cell: cellWidth, sum: Array.from(context.getImageData(0, 0, Math.min(canvas.width, Math.ceil(cellWidth * 40)), cellHeight).data) };
  });
}

/** Counts the pixels whose colour differs by more than the anti-alias noise (the terminal canvas is opaque, so alpha says nothing). */
const changed = (a: number[], b: number[]): number => {
  let n = 0;
  for (let i = 0; i < a.length; i += 4) if (Math.abs(a[i]! - b[i]!) + Math.abs(a[i + 1]! - b[i + 1]!) + Math.abs(a[i + 2]! - b[i + 2]!) > 120) n += 1;
  return n;
};

/** Fonts of every kind of fit: natural advance equal to the cell (Maple, Fira), different from it (Cascadia, Lilex, Martian, Iosevka), placed glyph by glyph (Monaspace), and without ligatures. */
const SAMPLE = ["maple-mono-nf", "fira-code", "monaspace-neon", "jetbrains-mono", "cascadia-code", "lilex", "martian-mono", "iosevka", "geist-mono", "recursive-mono", "paper-mono"];

for (const font of FONTS.filter((f) => SAMPLE.includes(f.id))) {
  for (const dpr of [1, 2]) {
    test(`${font.label}: ligatures ${font.ligatures ? "change the drawing" : "make no difference"} and the line keeps its cells at DPR ${dpr}`, async ({ browser }) => {
      test.setTimeout(120_000);
      const context = await browser.newContext({ baseURL, viewport: { width: 1920, height: 1080 }, deviceScaleFactor: dpr });
      try {
        await context.request.post("/__mock/reset");
        await context.request.post("/__mock/open-terminal");
        const page = await context.newPage();
        await page.goto(`/?mock=1&theme=paper&bg=none&font=${font.id}`);
        await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.isConnected() === true), { timeout: 30_000 }).toBe(true);
        await write(page, LINE);
        const off = await drawn(page, false);
        await page.screenshot({ path: tracerEvidencePath("ligatures", `off-${font.id}-dpr${dpr}.png`), clip: { x: 0, y: 0, width: 1000, height: 120 } });
        const on = await drawn(page, true);
        await page.screenshot({ path: tracerEvidencePath("ligatures", `on-${font.id}-dpr${dpr}.png`), clip: { x: 0, y: 0, width: 1000, height: 120 } });
        const difference = changed(off.sum, on.sum);
        console.log(`LIGATURE_TERMINAL ${JSON.stringify({ font: font.id, dpr, difference, off: { lastInk: off.lastInk, inkAfter: off.inkAfter }, on: { lastInk: on.lastInk, inkAfter: on.inkAfter, cursorLeft: on.cursorLeft } })}`);
        if (font.ligatures) expect(difference).toBeGreaterThan(20); else expect(difference).toBe(0);
        // The line ends on its cell with ligatures on, exactly as with them off.
        expect(on.cursorX).toBe(86);
        expect(on.inkAfter).toBe(0);
        expect(on.lastInk).toBeLessThan(on.cursorLeft);
        expect(on.lastInk).toBeGreaterThanOrEqual(on.cursorLeft - Math.ceil(on.cell));
      } finally {
        await context.close();
      }
    });
  }
}

/** Text with no ligature shape but with clusters of several UTF-16 units: an emoji, a private-use icon, a combining accent, a flag. */
const CLUSTERS = "x \u{1F600} \u{F0001} e\u0301 \u{1F1EE}\u{1F1F3} y";

for (const id of ["monaspace-neon", "monaspace-radon", "fira-code"]) {
  test(`${id}: emoji, icons, combining accents and flags are drawn whole, the same with ligatures on and off`, async ({ browser }) => {
    test.setTimeout(120_000);
    const context = await browser.newContext({ baseURL, viewport: { width: 1920, height: 1080 } });
    try {
      await context.request.post("/__mock/reset");
      await context.request.post("/__mock/open-terminal");
      const page = await context.newPage();
      await page.goto(`/?mock=1&theme=paper&bg=none&font=${id}`);
      await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.isConnected() === true), { timeout: 30_000 }).toBe(true);
      await write(page, CLUSTERS);
      const off = await drawn(page, false);
      const on = await drawn(page, true);
      // None of these has a ligature shape, so the two drawings must be the same pixels: a cluster split into its units would differ.
      expect(changed(off.sum, on.sum)).toBe(0);
    } finally {
      await context.close();
    }
  });
}

/** Where a cell column starts, in page pixels, from the canvas box and the renderer's cell width. */
async function columnBox(page: import("playwright/test").Page, column: number): Promise<{ x: number; y: number; width: number; height: number }> {
  return page.evaluate((c) => {
    const canvas = document.querySelector<HTMLCanvasElement>("#terminal-host canvas")!;
    const box = canvas.getBoundingClientRect();
    const metrics = window.__tracerTestDouble!.rendererMetrics()!;
    return { x: box.left + c * metrics.cellWidth, y: box.top, width: metrics.cellWidth, height: metrics.cellHeight };
  }, column);
}

for (const id of ["fira-code", "monaspace-neon", "cascadia-code"]) {
  test(`${id}: the cursor sits on one cell inside a ligature and a selection is whole cells`, async ({ browser }) => {
    test.setTimeout(120_000);
    const context = await browser.newContext({ baseURL, viewport: { width: 1920, height: 1080 }, deviceScaleFactor: 2 });
    try {
      await context.request.post("/__mock/reset");
      await context.request.post("/__mock/open-terminal");
      const page = await context.newPage();
      await page.goto(`/?mock=1&theme=paper&bg=none&font=${id}`);
      await expect.poll(() => page.evaluate(() => window.__tracerTestDouble?.isConnected() === true), { timeout: 30_000 }).toBe(true);
      // "x === y -> z": the ligatures sit at columns 2-4 and 8-9; the cursor moves back three cells, onto the ">" of "->".
      await write(page, "x === y -> z\u001b[3D");
      // sleep: the canvas repaints on the next frame after the switch or the write; no event marks the paint
      await page.waitForTimeout(80);
      const cursor = await page.evaluate(() => window.__tracerTestDouble!.rendererMetrics()!.cursorX);
      expect(cursor).toBe(9);
      const arrow = await columnBox(page, 8);
      await page.screenshot({ path: tracerEvidencePath("ligatures", `cursor-in-ligature-${id}.png`), clip: { x: arrow.x - 90, y: arrow.y - 2, width: 260, height: arrow.height + 4 } });
      // Select "==" (columns 3 to 5; the trailing space is trimmed from the copy) with the pointer: the selected cells draw one by one, so the ligature gives way to plain glyphs there.
      const from = await columnBox(page, 3), to = await columnBox(page, 6);
      await page.mouse.move(from.x + 2, from.y + from.height / 2);
      await page.mouse.down();
      await page.mouse.move(to.x - 2, to.y + to.height / 2, { steps: 4 });
      await page.mouse.up();
      // sleep: the canvas repaints on the next frame after the switch or the write; no event marks the paint
      await page.waitForTimeout(120);
      expect(await page.evaluate(() => window.__tracerTestDouble!.selectionText())).toBe("==");
      await page.screenshot({ path: tracerEvidencePath("ligatures", `selection-in-ligature-${id}.png`), clip: { x: from.x - 60, y: from.y - 2, width: 260, height: from.height + 4 } });
    } finally {
      await context.close();
    }
  });
}
