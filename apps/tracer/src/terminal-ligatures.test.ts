/** Verifies how a run of terminal text is split around ligature words, on a recording stand-in for the canvas context (#691, J1854). */
import { expect, test } from "bun:test";
import { installLigatureDrawing } from "./terminal-ligatures";

/**
 * A canvas context that records what is drawn: each entry says what was drawn, where (device pixels, from the transform), and in which state:
 * letter spacing, text rendering mode and sideways scale. The base transform is a plain scale of 1 (a pixel ratio of 1).
 */
function recorder(widthPerChar = 8.5) {
  const calls: string[] = [];
  let transform = { a: 1, b: 0, c: 0, d: 1, e: 0, f: 0 };
  const context = {
    font: "14px T", letterSpacing: "0.5px", textRendering: "optimizeSpeed", fontKerning: "auto",
    fillText(text: string, x: number, y: number) {
      calls.push(`${JSON.stringify(text)}@${(transform.a * x + transform.e).toFixed(1)},${y} ls=${context.letterSpacing} tr=${context.textRendering} sx=${transform.a.toFixed(3)}`);
    },
    measureText: (text: string) => ({ width: text.length * widthPerChar }),
    getTransform: () => ({ ...transform }),
    setTransform(a: number | typeof transform, b?: number, c?: number, d?: number, e?: number, f?: number) {
      transform = typeof a === "object" ? { ...a } : { a, b: b!, c: c!, d: d!, e: e!, f: f! };
    },
  };
  return { context: context as unknown as CanvasRenderingContext2D, calls };
}

/** The drawing options of a 9 px cell over a font whose glyphs advance 8.5 px, ligatures on. */
const options = (over: Partial<{ active: boolean; perGlyph: boolean; natural: number }> = {}) => ({
  active: () => over.active ?? true, cellWidth: () => 9, naturalWidth: () => over.natural ?? 8.5, perGlyph: () => over.perGlyph ?? false,
});

test("inactive: every call goes straight to the browser", () => {
  const { context, calls } = recorder();
  installLigatureDrawing(context, options({ active: false }));
  context.fillText("a -> b", 0, 12);
  expect(calls).toEqual(['"a -> b"@0.0,12 ls=0.5px tr=optimizeSpeed sx=1.000']);
});

test("a run without a ligature shape is one call", () => {
  const { context, calls } = recorder();
  installLigatureDrawing(context, options());
  context.fillText("hello (world), x = 1;", 0, 12);
  expect(calls).toEqual(['"hello (world), x = 1;"@0.0,12 ls=0.5px tr=optimizeSpeed sx=1.000']);
});

test("a ligature word is drawn alone on its own cells, scaled to fill them, with no letter spacing", () => {
  const { context, calls } = recorder();
  installLigatureDrawing(context, options());
  context.fillText("a -> b", 9, 12);
  // The plain stretches come first, in the renderer's own state; "->" starts at cell 3 (9 + 2 cells) and covers two cells: 18 / 17 = 1.059.
  expect(calls).toEqual([
    '"a "@9.0,12 ls=0.5px tr=optimizeSpeed sx=1.000', '" b"@45.0,12 ls=0.5px tr=optimizeSpeed sx=1.000', '"->"@27.0,12 ls=0px tr=auto sx=1.059',
  ]);
  // The context is back to its own spacing, rendering mode and scale afterwards.
  expect(context.letterSpacing).toBe("0.5px");
  expect(context.textRendering).toBe("optimizeSpeed");
  expect(context.getTransform().a).toBe(1);
});

test("a word that is all ligature draws once, and spaces between words draw nothing of their own", () => {
  const { context, calls } = recorder();
  installLigatureDrawing(context, options());
  context.fillText("=== !=", 0, 12);
  expect(calls).toEqual(['" "@27.0,12 ls=0.5px tr=optimizeSpeed sx=1.000', '"==="@0.0,12 ls=0px tr=auto sx=1.059', '"!="@36.0,12 ls=0px tr=auto sx=1.059']);
});

test("a font placed glyph by glyph draws its plain cells one by one and the ligature word whole", () => {
  const { context, calls } = recorder();
  installLigatureDrawing(context, options({ perGlyph: true }));
  context.fillText("a b->c", 0, 12);
  expect(calls).toEqual(['"a"@0.0,12 ls=0.5px tr=optimizeSpeed sx=1.000', '"b->c"@18.0,12 ls=0px tr=auto sx=1.059']);
});

test("a wrong natural width draws the word unscaled instead of distorting it", () => {
  const { context, calls } = recorder();
  installLigatureDrawing(context, options({ natural: 2 }));
  context.fillText("->", 0, 12);
  expect(calls).toEqual(['"->"@0.0,12 ls=0px tr=auto sx=1.000']);
});

test("removing the replacement gives the browser's own fillText back", () => {
  class Context { font = "14px T"; fillText(): void {} save(): void {} restore(): void {} }
  const context = new Context() as unknown as CanvasRenderingContext2D;
  const remove = installLigatureDrawing(context, options());
  expect(Object.hasOwn(context, "fillText")).toBe(true);
  remove();
  expect(Object.hasOwn(context, "fillText")).toBe(false);
});
