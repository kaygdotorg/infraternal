/**
 * Pixel measurement of text on glass, shared by the glass contrast specs (D365, #448).
 *
 * `measure` takes every run of text inside one element, reads its colour from the computed style, and reads what is behind
 * it from a screenshot taken with every glyph made transparent, so blur, saturation, the glass bed and the page behind are
 * all in the number. A hover tooltip over the element has its own glyphs hidden too (it is another surface, with its own check). Runs on a theme swatch, and runs outside the element's own box (scrolled out of a clipped list), are skipped. It returns the lowest contrast of each run against the lightest and the darkest pixel under it.
 *
 * A run inside an element faded by `opacity` (a disabled button dimmed whole, #853) is seen fainter than its colour says: the
 * faded element is blended, glyphs and fill together, with whatever is behind it. For such a run a second capture is taken with
 * the faded element hidden, which gives that backdrop, and each pixel's glyph is composited exactly from the run's colour, the
 * pixel under the glyph and the backdrop; the run's ratio is the lowest over its pixels.
 */
import type { Page } from "playwright/test";

/** One run of text in the popover: what it says, its colour (rgba) and its box on the page. */
export interface Run { text: string; colour: [number, number, number, number]; x: number; y: number; w: number; h: number; faded: number }
/** The lowest contrast measured for one text run. */
export interface Result { text: string; ratio: number; colour: string }

/** Contrast of every text run in `selector`'s popover against the pixels under it; the lowest first. */
export async function measure(page: Page, selector: string): Promise<Result[] & { hidden: Buffer }> {
  const box = await page.locator(selector).first().boundingBox();
  if (!box) throw new Error(`${selector} has no box`);
  const runs: Run[] = await page.evaluate((sel) => {
    const root = document.querySelector(sel)!;
    const out: Run[] = [];
    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
    for (let n = walker.nextNode(); n; n = walker.nextNode()) {
      const text = (n.textContent ?? "").trim();
      const parent = n.parentElement;
      if (!text || !parent) continue;
      const style = getComputedStyle(parent);
      if (style.visibility === "hidden" || Number(style.opacity) === 0) continue;
      // A theme swatch is a picture of another theme's colours, not text on the glass.
      if (parent.closest(".swatch")) continue;
      const range = document.createRange();
      range.selectNodeContents(n);
      const r = range.getBoundingClientRect();
      if (r.width < 1 || r.height < 1) continue;
      // Scrolled out of a clipped list: not on screen, so nobody reads it.
      const rootBox = root.getBoundingClientRect();
      if (r.bottom > rootBox.bottom + 1 || r.top < rootBox.top - 1 || r.right > rootBox.right + 1 || r.left < rootBox.left - 1) continue;
      const m = /rgba?\(([^)]+)\)/.exec(style.color) ?? [];
      const [rr = 0, gg = 0, bb = 0, aa = 1] = (m[1] ?? "").split(/[ ,/]+/).filter(Boolean).map(Number);
      // The opacity of every element from the text up to the document's root, past the measured element: a fade on any
      // ancestor (a whole card faded in) is seen in the label too (see the module note). The outermost faded one is marked,
      // so the backdrop capture can hide it.
      let faded = 1, outermost: Element | undefined;
      for (let e: Element | null = parent; e; e = e.parentElement) {
        const o = Number(getComputedStyle(e).opacity);
        if (o < 1) { faded *= o; outermost = e; }
      }
      outermost?.setAttribute("data-pixels-faded", "");
      out.push({ text, colour: [rr, gg, bb, aa], x: r.x, y: r.y, w: r.width, h: r.height, faded });
    }
    return out;
  }, selector);
  // Hide every glyph so the screenshot holds only what is behind the text.
  const hide = await page.addStyleTag({ content: `${selector}, ${selector} * { color: transparent !important; text-shadow: none !important; -webkit-text-fill-color: transparent !important; } ${selector} svg, .tip svg { visibility: hidden !important; } .tip, .tip * { color: transparent !important; text-shadow: none !important; -webkit-text-fill-color: transparent !important; }` });
  // Two animation frames, not a sleep: the capture must not be taken before the hiding style has painted. On a loaded host a fixed
  // 80 ms was sometimes shorter than a frame, the glyphs were still in the capture, and a white label then measured against its own
  // lightest pixels (1.05:1, and 3.88:1 on a glyph in the full run of #448).
  await page.evaluate(() => new Promise<void>((done) => { requestAnimationFrame(() => { requestAnimationFrame(() => { done(); }); }); }));
  // Captured until two captures in a row are identical: a capture taken before the hiding style reached the screen differs from the
  // next one, so a stale frame can never be the one that is measured.
  let png = await page.screenshot({ clip: box });
  for (let attempt = 0; attempt < 8; attempt++) {
    const again = await page.screenshot({ clip: box });
    if (again.equals(png)) break;
    png = again;
  }
  // What is behind a faded element: the same capture with that element hidden.
  let behind: Buffer | undefined;
  if (runs.some((run) => run.faded < 1)) {
    const gone = await page.addStyleTag({ content: "[data-pixels-faded] { opacity: 0 !important; transition: none !important; }" });
    await page.evaluate(() => new Promise<void>((done) => { requestAnimationFrame(() => { requestAnimationFrame(() => { done(); }); }); }));
    behind = await page.screenshot({ clip: box });
    for (let attempt = 0; attempt < 8; attempt++) {
      const again = await page.screenshot({ clip: box });
      if (again.equals(behind)) break;
      behind = again;
    }
    await gone.evaluate((el) => { (el as unknown as Element).remove(); });
    await page.evaluate(() => { for (const e of document.querySelectorAll("[data-pixels-faded]")) e.removeAttribute("data-pixels-faded"); });
  }
  await hide.evaluate((el) => { (el as unknown as Element).remove(); });
  const dataUrl = `data:image/png;base64,${png.toString("base64")}`;
  const behindUrl = behind ? `data:image/png;base64,${behind.toString("base64")}` : undefined;
  const ratios = await page.evaluate(async ({ url, behindUrl, runs, box }) => {
    const img = await createImageBitmap(await (await fetch(url)).blob());
    const scale = img.width / box.width;
    const c = new OffscreenCanvas(img.width, img.height);
    const ctx = c.getContext("2d")!;
    ctx.drawImage(img, 0, 0);
    let back: CanvasRenderingContext2D | OffscreenCanvasRenderingContext2D | undefined;
    if (behindUrl) {
      const b = await createImageBitmap(await (await fetch(behindUrl)).blob());
      back = new OffscreenCanvas(b.width, b.height).getContext("2d")!;
      back.drawImage(b, 0, 0);
    }
    const lum = (r: number, g: number, b: number): number => {
      const f = (v: number): number => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
      return 0.2126 * f(r) + 0.7152 * f(g) + 0.0722 * f(b);
    };
    return runs.map((run) => {
      const x = Math.max(0, Math.floor((run.x - box.x) * scale)), y = Math.max(0, Math.floor((run.y - box.y) * scale));
      const w = Math.max(1, Math.min(img.width - x, Math.ceil(run.w * scale))), h = Math.max(1, Math.min(img.height - y, Math.ceil(run.h * scale)));
      const px = ctx.getImageData(x, y, w, h).data;
      const [tr, tg, tb, ta] = run.colour;
      if (run.faded < 1 && back) {
        // A faded run, pixel by pixel. P is the pixel with the glyph hidden (the faded fill over the backdrop) and B the
        // backdrop alone; a browser composites the faded group as op * group + (1 - op) * B, so a glyph pixel is
        // op * ta * text + (1 - ta) * P + ta * (1 - op) * B, in each channel.
        const bpx = back.getImageData(x, y, w, h).data;
        const op = run.faded;
        let lowest = Infinity;
        for (let i = 0; i < px.length; i += 4) {
          const glyph = [tr, tg, tb].map((t, k) => op * ta * t + (1 - ta) * px[i + k]! + ta * (1 - op) * bpx[i + k]!);
          const g = lum(glyph[0]!, glyph[1]!, glyph[2]!), b = lum(px[i]!, px[i + 1]!, px[i + 2]!);
          lowest = Math.min(lowest, (Math.max(g, b) + 0.05) / (Math.min(g, b) + 0.05));
        }
        return { text: run.text, ratio: lowest, colour: `rgb(${tr} ${tg} ${tb} / ${ta}), faded to ${op.toFixed(2)}` };
      }
      let lo: number[] = [255, 255, 255], hi: number[] = [0, 0, 0], loL = 2, hiL = -1;
      for (let i = 0; i < px.length; i += 4) {
        const l = lum(px[i]!, px[i + 1]!, px[i + 2]!);
        if (l < loL) { loL = l; lo = [px[i]!, px[i + 1]!, px[i + 2]!]; }
        if (l > hiL) { hiL = l; hi = [px[i]!, px[i + 1]!, px[i + 2]!]; }
      }
      const ratioOver = (bg: number[]): number => {
        const t = lum(tr * ta + bg[0]! * (1 - ta), tg * ta + bg[1]! * (1 - ta), tb * ta + bg[2]! * (1 - ta));
        const b = lum(bg[0]!, bg[1]!, bg[2]!);
        return (Math.max(t, b) + 0.05) / (Math.min(t, b) + 0.05);
      };
      return { text: run.text, ratio: Math.min(ratioOver(lo), ratioOver(hi)), colour: `rgb(${tr} ${tg} ${tb} / ${ta})` };
    });
  }, { url: dataUrl, behindUrl, runs, box }).then((all) => all.sort((a, b) => a.ratio - b.ratio));
  // The capture with every glyph hidden rides along, so a low reading can be looked at: it is what the runs were measured against.
  return Object.assign(ratios, { hidden: png });
}

/**
 * Contrast of a control's 1 px edge against what is around it (TASTE 56: control edges meet 3:1, #853).
 *
 * Takes one capture of the control's box grown by a few pixels, with every glyph in it hidden, and along the middle half of the
 * top and the bottom side compares the edge with the pixel two CSS pixels outside it. The edge is the strongest pixel of each
 * column within the first 1.5 CSS pixels inside the box, where a border or an inset 1 px shadow paints whichever device pixel a
 * fractional box position puts it on. The sides are used, not the ends, because a pill has no straight end.
 * Returns the lowest ratio over every sampled column, so one faint stretch of edge is enough to fail.
 */
export async function measureEdge(page: Page, selector: string): Promise<number> {
  const box = await page.locator(selector).first().boundingBox();
  if (!box) throw new Error(`${selector} has no box`);
  const pad = 4;
  const clip = { x: box.x - pad, y: box.y - pad, width: box.width + 2 * pad, height: box.height + 2 * pad };
  const hide = await page.addStyleTag({ content: `${selector}, ${selector} * { color: transparent !important; -webkit-text-fill-color: transparent !important; } ${selector} svg { visibility: hidden !important; }` });
  await page.evaluate(() => new Promise<void>((done) => { requestAnimationFrame(() => { requestAnimationFrame(() => { done(); }); }); }));
  const png = await page.screenshot({ clip });
  await hide.evaluate((el) => { (el as unknown as Element).remove(); });
  return page.evaluate(async ({ url, clip, pad }) => {
    const img = await createImageBitmap(await (await fetch(url)).blob());
    // Each axis has its own scale: a box that starts on a fraction of a pixel is captured a pixel wider or taller.
    const sx = img.width / clip.width, sy = img.height / clip.height;
    const c = new OffscreenCanvas(img.width, img.height);
    const ctx = c.getContext("2d")!;
    ctx.drawImage(img, 0, 0);
    const data = ctx.getImageData(0, 0, img.width, img.height).data;
    const lum = (i: number): number => {
      const f = (v: number): number => { v /= 255; return v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4; };
      return 0.2126 * f(data[i]!) + 0.7152 * f(data[i + 1]!) + 0.0722 * f(data[i + 2]!);
    };
    const at = (x: number, y: number): number => (Math.min(img.height - 1, Math.floor(y * sy)) * img.width + Math.min(img.width - 1, Math.floor(x * sx))) * 4;
    const ratio = (a: number, b: number): number => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
    const w = clip.width - 2 * pad, h = clip.height - 2 * pad;
    let lowest = Infinity;
    // The box can start on a fraction of a device pixel, so the edge line is looked for in a band of 1.5 CSS pixels inside each
    // side: per column the strongest pixel of that band is the edge, and the column's ratio is that pixel against the outside.
    const band = (x: number, from: number, to: number, outside: number): number => {
      let best = 1;
      for (let y = from; y <= to; y += 1 / sy) best = Math.max(best, ratio(lum(at(x, y)), lum(at(x, outside))));
      return best;
    };
    for (let x = pad + w / 4; x <= pad + (3 * w) / 4; x += 1) {
      lowest = Math.min(lowest, band(x, pad, pad + 1.5, pad - 2));
      lowest = Math.min(lowest, band(x, pad + h - 1.5, pad + h - 1 / sy, pad + h + 2));
    }
    return lowest;
  }, { url: `data:image/png;base64,${png.toString("base64")}`, clip, pad });
}
