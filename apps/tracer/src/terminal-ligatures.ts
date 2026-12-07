// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Coding ligatures in the terminal canvas (#691, J1854): the account's switch, and the canvas drawing that makes them appear on the cell grid.
 *
 * **Why this needs code.** The renderer draws a run of plain ASCII cells with one `fillText` and stretches the font's natural advance onto
 * the device-pixel cell with canvas `letterSpacing`. Chromium (and WebKit) switch contextual alternates (`calt`) off for any text with a
 * non-zero letter spacing, so the run never shows `->` or `===` as one glyph (measured: `test/font-ligatures.spec.ts`). Switching the spacing
 * off for the whole run would put long lines off their cells, so only the words that can form a ligature are drawn another way:
 * with no letter spacing, and the context scaled sideways by the few percent that puts the word's natural width exactly on its cells.
 * Every other cell of the row keeps the exact placement it has always had.
 *
 * **Cost.** The renderer keeps the canvas in "optimizeSpeed" (fast shaping, no ligatures, no kerning). Only a ligature word switches to full
 * shaping, for that one call, so a screen without such words costs nothing extra. (The first version left the whole canvas in full shaping and a code-dense screen redrew about 1 ms slower; the numbers are in `test/font-ligatures-bench.spec.ts`.)
 *
 * **What stays true on the grid.** A ligature word covers whole cells: the first glyph starts at the first cell's left edge and the last
 * glyph ends at the last cell's right edge, so the cursor, a selection and the column of everything after the word are exactly where they
 * were. The renderer draws selected cells one at a time, and a colour change splits a run, so a ligature never spans either: a selection or a
 * differently coloured cell shows the plain glyphs. The cursor block covers one cell and shows that cell's own glyph.
 *
 * **What wakes up.** Nothing: the switch is a stored value plus one `window` event, fired only when the person changes it. No timer, no poll.
 */

/** Dispatched on `window` when the switch changes, so every open terminal redraws. */
export const LIGATURES_EVENT = "tracer:ligatures";

/** The account's switch. On unless the account turned it off; a font without code ligatures ignores it. */
let enabled = true;

/** True when the account wants coding ligatures (the default). */
export const ligaturesEnabled = (): boolean => enabled;

/** Sets the account's switch and tells the open terminals; returns whether it changed. */
export function setLigaturesEnabled(next: boolean): boolean {
  if (enabled === next) return false;
  enabled = next;
  window.dispatchEvent(new Event(LIGATURES_EVENT));
  return true;
}

/**
 * Two neighbouring operator characters, `www` or a hex prefix: the shapes the shipped fonts turn into ligatures (`->` `=>` `!=` `===`
 * `<=` `>=` `::` `//` `|>` `www` and their longer forms). Brackets, quotes, commas and semicolons are left out because no
 * shipped font joins them, and plain words never match, so ordinary text takes the normal path at the cost of one linear scan.
 */
const CANDIDATE = /[-=<>!|&:.*/+~#$%?^\\_]{2}|www|0x/;
/** One word of a run: ligatures never reach across a space, so a word is the unit that is drawn as a whole. */
const WORD = /\S+/g;
/**
 * A run of printable ASCII only. Anything else (an emoji, an icon in the private-use planes, a letter with a combining accent, a flag) is a
 * cluster of several UTF-16 units that must reach the browser whole: split by unit it falls apart. The renderer sends such text as its own
 * call, so a call that is not plain ASCII goes straight through, whatever the font.
 */
const PLAIN_ASCII = /^[ -~]*$/;

/**
 * Whether the browser's canvas has `textRendering`, asked of the context's prototype. Never ask a context that has been assigned to: where
 * the property is missing (Safari) an assignment adds it as an own property, and `"textRendering" in context` is then true although the
 * browser ignores it. Call this once, before the first assignment.
 */
export const supportsTextRendering = (prototype: object = CanvasRenderingContext2D.prototype): boolean => "textRendering" in prototype;

/** What the drawing needs to know about the renderer, read afresh on every call because the cell size and font change at run time. */
export interface LigatureDrawing {
  /** True when ligatures should show now: the switch is on and the font has code ligatures. */
  active(): boolean;
  /** The width of one cell in CSS pixels, as the renderer places glyphs. */
  cellWidth(): number;
  /** The font's own advance of one glyph in CSS pixels, before the renderer stretches it onto the cell (the renderer measures it once per font). */
  naturalWidth(): number;
  /** True for a font whose glyphs must each be placed on their own cell (`placeGlyphs` in the font registry); its words are measured, not assumed. */
  perGlyph(): boolean;
  /**
   * True when the switch is off, the font has ligatures, and the browser cannot turn them off with `textRendering` (Safari has no such
   * property), so a ligature word must be drawn one glyph at a time: a glyph alone cannot join its neighbour.
   */
  suppress(): boolean;
}

/** The most distinct words whose natural width is remembered; the table is dropped whole when it fills, because a screen of text repeats few words. */
const MEASURE_LIMIT = 512;

/** A ligature word found in a run: where it starts (in cells, from the run's start) and its text. */
interface Found { at: number; word: string }

/**
 * Replaces `fillText` on one canvas context so that runs with ligature words show them (see the module comment). Plain text, and every
 * call while ligatures are inactive, goes straight to the browser's own `fillText`. Returns the function that removes the replacement.
 *
 * A run is drawn in two steps so that the state changes cost once per run, not once per word: first the plain stretches between the words
 * (in the state the renderer left, which is its fast mode), then every ligature word together (full shaping, no letter spacing, one
 * sideways scale per word set straight on the transform).
 */
export function installLigatureDrawing(context: CanvasRenderingContext2D, drawing: LigatureDrawing): () => void {
  const native = context.fillText.bind(context);
  /** Natural widths by font and word, for fonts placed glyph by glyph; the font string is part of the key because the width belongs to the face and size. */
  const widths = new Map<string, number>();
  const spaced = context as CanvasRenderingContext2D & { letterSpacing?: string };
  /** The words of the run being drawn, reused between calls so a frame allocates nothing per run. */
  const found: Found[] = [];

  /** The width a word takes when drawn with no letter spacing, in CSS pixels. */
  const measured = (word: string, font: string): number => {
    const key = `${font}\u0000${word}`;
    let width = widths.get(key);
    if (width === undefined) {
      if (widths.size >= MEASURE_LIMIT) widths.clear();
      width = context.measureText(word).width;
      widths.set(key, width);
    }
    return width;
  };

  /** Draws the cells of a stretch between ligature words: one glyph per cell for fonts that need it, else one call with the renderer's spacing. */
  const drawPlain = (text: string, x: number, y: number, cell: number, glyphs: boolean): void => {
    if (!glyphs) { native(text, x, y); return; }
    for (let i = 0; i < text.length; i += 1) if (text[i] !== " ") native(text[i]!, x + i * cell, y);
  };

  const replacement = function (text: string, x: number, y: number, maxWidth?: number): void {
    if (maxWidth !== undefined) { native(text, x, y, maxWidth); return; }
    if (text.length < 2 || !PLAIN_ASCII.test(text)) { native(text, x, y); return; }
    if (!drawing.active()) {
      // Switched off. Where the browser shapes ligatures regardless, a run that could form one is drawn glyph by glyph; any other run is untouched.
      if (!CANDIDATE.test(text) || !drawing.suppress()) { native(text, x, y); return; }
      const step = drawing.cellWidth();
      for (let i = 0; i < text.length; i += 1) if (text[i] !== " ") native(text[i]!, x + i * step, y);
      return;
    }
    const glyphs = drawing.perGlyph();
    const cell = drawing.cellWidth();
    if (!CANDIDATE.test(text)) { drawPlain(text, x, y, cell, glyphs); return; }
    found.length = 0;
    let from = 0;
    for (const match of text.matchAll(WORD)) {
      const word = match[0], at = match.index;
      if (!CANDIDATE.test(word)) continue;
      if (at > from) drawPlain(text.slice(from, at), x + from * cell, y, cell, glyphs);
      found.push({ at, word });
      from = at + word.length;
    }
    if (from < text.length) drawPlain(text.slice(from), x + from * cell, y, cell, glyphs);
    if (found.length === 0) return;

    // The words: full shaping with kerning off (kerning would move glyphs off their cells) and no letter spacing, then back to what the renderer had.
    const base = context.getTransform();
    const rendering = context.textRendering, kerning = context.fontKerning, spacing = spaced.letterSpacing;
    context.textRendering = "auto";
    context.fontKerning = "none";
    if (typeof spacing === "string") spaced.letterSpacing = "0px";
    const font = glyphs ? context.font : "";
    const natural = drawing.naturalWidth();
    for (const { at, word } of found) {
      // Each glyph advances by the font's natural width, so cell / natural puts every glyph on its cell. A font placed glyph by glyph
      // does not advance evenly (the browser rounds each advance), so its word is measured. A scale far from 1 means a wrong
      // measurement (a face still loading): draw unscaled rather than distort.
      const wanted = word.length * cell, have = glyphs ? measured(word, font) : word.length * natural;
      const scale = have > 0 ? wanted / have : 1;
      // The transform is a plain scale (the renderer only ever scales for the pixel ratio), so a move of `at` cells is `a` device pixels per CSS pixel.
      context.setTransform(base.a * (scale > 0.5 && scale < 2 ? scale : 1), base.b, base.c, base.d, base.e + (x + at * cell) * base.a, base.f);
      native(word, 0, y);
    }
    context.setTransform(base);
    context.textRendering = rendering;
    context.fontKerning = kerning;
    if (typeof spacing === "string") spaced.letterSpacing = spacing;
  };
  Object.defineProperty(context, "fillText", { value: replacement, configurable: true, writable: true });
  return () => { delete (context as { fillText?: unknown }).fillText; };
}
