// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Finds the login form on a page and fills one released item into it (#830 B1, #784).
 *
 * This runs inside the page, in the extension's isolated world, only after the person asks for a fill: the toolbar
 * action or the shortcut gives the extension temporary access to that one tab, and the extension injects this code into
 * the top-level document. It is never registered on every page.
 *
 * What it promises:
 * - It never reads a field's value. Classification uses only what the page says about a field: its type, its
 *   `autocomplete` tokens, its name, id, label, placeholder and `inputmode`, its length limit and whether it can be seen.
 *   The one property it writes is `value`, through the element's own setter, and it never reads it back.
 * - It sends nothing about the page anywhere. `scanPage` returns only which kinds of field it found (`username`,
 *   `password`, `otp`); the element references stay in the page's isolated world.
 * - It fills only fields that are still eligible at the moment of the fill: connected, visible, enabled, writable and
 *   still the same kind. A page that changed its form since the scan (a single-page app that re-rendered, a step that
 *   moved on) gets a fresh scan, never a fill into a stale element.
 * - It never submits a form, clicks a button or touches the clipboard.
 *
 * Reach: the document and every open shadow root under it, plus closed shadow roots when the browser gives the
 * extension a way in (`openOrClosedShadowRoot`). Frames are out of this slice: the match policy refuses them.
 *
 * What "can be seen" means (#830, D491): the browser decides geometry, clipping, modals and occlusion, and this code asks it,
 * once per field it might write. A field must be in place (its middle in view and at least half of each axis showing, after the
 * page was scrolled to it as a person would scroll), and must be the topmost element at nine random points of its box
 * (`elementFromPoint`, followed down through shadow roots); after `focus()` it must be the
 * document's active element, which an inert or modal-blocked element never is (HTML §6.6.3, §4.11.4). What a hit test cannot
 * see is paint: opacity multiplied down the ancestors, masks (judged fail-closed) and `checkVisibility()` for boxes, visibility
 * and content visibility. Nothing here models overflow, `clip-path`, `clip`, containing blocks, the top layer's escape or
 * scroll reach. The one exception is which viewport axes a person can scroll (see `scrollLikeAPerson`), because a script's
 * scroll is not a person's. One cover stays open on purpose: a box with `pointer-events: none` is skipped by the hit test, so a field
 * under one reads as visible and is filled. The owner chose on 2026-12-11 not to chase it (the fill would have to rebuild the
 * browser's paint to judge it); the fill menu names every kind it will fill instead (docs/design/secrets-fill-release.md).
 */

/** The kinds of field a login can fill. */
export type FieldKind = "username" | "password" | "otp";

/** The values one released item gives the fill. Each is optional: an item may have no one-time code. */
export type FillValues = Partial<Record<FieldKind, string>>;

/**
 * What the extension learns from a scan: which kinds of field the chosen form has, in the order username, password,
 * one-time code. No names, no values, no counts beyond that.
 */
export interface FormSummary {
  readonly fields: readonly FieldKind[];
}

/** A box as `getBoundingClientRect` gives it, in CSS pixels relative to the viewport. */
export interface Box {
  readonly width: number;
  readonly height: number;
  readonly left: number;
  readonly top: number;
}

/**
 * The computed-style properties the paint rule reads, as `getComputedStyle` serialises them. Geometry (overflow, clips,
 * containing blocks, scroll reach) is not here on purpose: the browser decides it, and the fill asks it with a hit test
 * (see `hitsField`).
 */
export interface StyleView {
  readonly opacity: string;
  /** Only read to tell whether the box can be in the top layer (`fixed` or `absolute`). */
  readonly position: string;
  /** Asked of the page's root and body (which axes of the viewport a person can scroll, see `scrollLikeAPerson`), and of a label and its pseudo-elements (whether they clip what they draw, see `clipsContent`). */
  readonly overflowX?: string;
  readonly overflowY?: string;
  /** The computed `contain`, asked of the root and the body only: layout, paint, content or strict containment stops body's overflow from reaching the viewport. */
  readonly contain?: string;
  readonly filter?: string;
  /** What a label of the field draws (see `paintsOwnBox` and `labelsOf`): colours, border widths, outline, shadow, backdrop filter, and the `content` of its `::before` and `::after`. */
  readonly backgroundColor?: string;
  readonly backgroundImage?: string;
  readonly backdropFilter?: string;
  readonly boxShadow?: string;
  readonly outlineStyle?: string;
  readonly outlineWidth?: string;
  /** How far the outline is held off the border edge; with its width it says how far an outline reaches past the box (see `reachOf`). */
  readonly outlineOffset?: string;
  /** The computed `display`, read for a label and its `::before` and `::after`: only a value in `CLIPPING_DISPLAYS` honours `overflow` (see `clipsContent`). */
  readonly display?: string;
  /** The computed `overflow-clip-margin`: how far an `overflow: clip` box draws past its edge (see `clipsContent`). */
  readonly overflowClipMargin?: string;
  readonly borderTopWidth?: string;
  readonly borderRightWidth?: string;
  readonly borderBottomWidth?: string;
  readonly borderLeftWidth?: string;
  /** The border's styles, colours and image, read only for a label, to tell a painted border from one that is `none` or transparent (see `borderInk`). */
  readonly borderTopStyle?: string;
  readonly borderRightStyle?: string;
  readonly borderBottomStyle?: string;
  readonly borderLeftStyle?: string;
  readonly borderTopColor?: string;
  readonly borderRightColor?: string;
  readonly borderBottomColor?: string;
  readonly borderLeftColor?: string;
  readonly borderImageSource?: string;
  readonly content?: string;
  /** The computed `mix-blend-mode`: anything but `normal` can erase a drawn box into its backdrop (see `paints`). */
  readonly mixBlendMode?: string;
  /** The computed `font-size`, read only for the field itself: under 1 px it draws no glyph. */
  readonly fontSize?: string;
  /** The used size and padding of a label's pseudo-element, read only to bound how much of a field it can paint over (see `labelsOf`). */
  readonly width?: string;
  readonly height?: string;
  readonly paddingTop?: string;
  readonly paddingRight?: string;
  readonly paddingBottom?: string;
  readonly paddingLeft?: string;
  /** The properties below decide whether a mask's stops and the field's rectangle share one coordinate space (see `warpsSpace`). */
  readonly transform?: string;
  readonly perspective?: string;
  /** The individual transform properties; the computed `transform` stays `none` when only these are set. */
  readonly translate?: string;
  readonly rotate?: string;
  readonly scale?: string;
  /** The box's own CSS `zoom` (Chromium 158 computes it per element, `1` when unset); an ancestor's zoom scales the box's whole subtree. */
  readonly zoom?: string;
  /** Motion path (CSS Motion Path 1 §2): a box with an offset path is positioned and turned by it. */
  readonly offsetPath?: string;
  /** The computed `mask-image` (the `mask` shorthand and `-webkit-mask-image` set it): a mask clips its box (CSS Masking 1 §6). */
  readonly maskImage?: string;
  /**
   * The prefixed `-webkit-mask-box-image` and its `-source` longhand (CSS Masking 1 §7, `mask-border`, in its prefixed
   * form). Chromium 158 computes both and clips with them; the unprefixed `mask-border` is not computed there.
   */
  readonly webkitMaskBoxImage?: string;
  readonly webkitMaskBoxImageSource?: string;
  /** The computed mask longhands that decide whether a mask paints anything over the box; each is a comma-separated list, one entry per layer. */
  readonly maskSize?: string;
  readonly maskPosition?: string;
  readonly maskRepeat?: string;
  readonly maskComposite?: string;
  readonly maskMode?: string;
  /** The computed `mask-clip` and `mask-origin`; a mask is read only when both are `border-box`. */
  readonly maskClip?: string;
  readonly maskOrigin?: string;
}

/** True for a computed value that is set to something: not empty, not `none`. */
const isSet = (value: string | undefined): boolean => value !== undefined && value !== "" && value !== "none";

/** Splits a computed list on the commas that are not inside parentheses (`rgb(0, 0, 0)` stays whole). */
function splitList(list: string): string[] {
  const parts: string[] = [];
  let depth = 0, start = 0;
  for (let i = 0; i < list.length; i++) {
    const c = list[i];
    if (c === "(") depth++;
    else if (c === ")") depth--;
    else if (c === "," && depth === 0) { parts.push(list.slice(start, i).trim()); start = i + 1; }
  }
  parts.push(list.slice(start).trim());
  return parts;
}

/** One filter function of a computed `filter` list: its name and what is inside the parentheses (one level of nested parentheses is allowed, for `drop-shadow(rgb(0, 0, 0) 0px 1px 2px)`). */
const FILTER_FUNCTION = /([a-z-]+)\(((?:[^()]|\([^()]*\))*)\)/gu;

/** A filter amount as a number: `1.2`, or `120%` as 1.2; NaN for anything else (`calc()`, a unit, a word). */
function filterAmount(raw: string): number {
  const text = raw.trim();
  if (text === "") return 1;
  return text.endsWith("%") ? Number(text.slice(0, -1)) / 100 : Number(text);
}

/**
 * What the filters met so far, down the whole walk from the field up, add up to (#830, D491): each function on the allowlist
 * is harmless alone, and composed they are not (`contrast(0.5)` eight times is a flat grey, `blur(2px)` forty times a smear;
 * measured in Chromium 158, each painted none of the 6400 pixels of a red field). So every function adds to one running total
 * and `filtersLeaveItDrawn` judges the totals once at the end of the walk, whether the functions share a list or sit on
 * different ancestors.
 */
interface FilterTotals {
  /** The product of every `brightness()` amount. */
  brightness: number;
  /** The product of every `contrast()` amount. */
  contrast: number;
  /** The sum of every `blur()` radius in px: independent blurs add in variance, so their sum is a safe upper bound. */
  blur: number;
}

/** A total with nothing in it yet. */
const noFilters = (): FilterTotals => ({ brightness: 1, contrast: 1, blur: 0 });

/**
 * Whether the totals of every filter in a walk still leave a box drawn: brightness in [0.5, 1.5], contrast in [0.5, 2] and at most
 * 2 px of blur, the same bounds as each function alone (see `filterFactor`).
 */
function filtersLeaveItDrawn(totals: FilterTotals): boolean {
  return totals.brightness >= 0.5 && totals.brightness <= 1.5 && totals.contrast >= 0.5 && totals.contrast <= 2 && totals.blur <= 2;
}

/**
 * The factor a computed `filter` list multiplies the box's paint by, or undefined when the list is one this cannot prove leaves
 * the box drawn (#830, D491). It fails closed: a denylist cannot cover Filter Effects (`contrast(0) brightness(2)` paints a
 * white box, `brightness(0) invert(1)` another, `blur(1000px)` a smear that is gone, and a `url()` filter is an SVG filter that
 * can draw nothing and cannot be read from here), so only these are accepted, each as measured in Chromium 158 to leave a field
 * visible:
 * - `opacity()`, which fades the box exactly as `opacity` does while `checkVisibility` and the hit test still see it, so it
 *   counts toward the same least opacity (the factor returned);
 * - `drop-shadow()`, `grayscale()`, `sepia()`, `saturate()` and `hue-rotate()`, which keep a box's lightness;
 * - `brightness()` within [0.5, 1.5] and `contrast()` within [0.5, 2]: outside them text and field fade into one colour;
 * - `blur()` of at most 2 px, which softens a box without removing it.
 * Everything else, `invert()` and `url()` included, and any text that is not a filter function, refuses. Every brightness,
 * contrast and blur is also added to `totals`, which the caller judges over the whole walk (see `FilterTotals`): the bounds
 * above hold for the product or the sum of all of them, not for each alone.
 */
function filterFactor(filter: string | undefined, totals: FilterTotals): number | undefined {
  // Nearly every box has no filter: skip the parsing, which runs once per ancestor of every field.
  if (filter === undefined || filter === "" || filter === "none") return 1;
  if (filter.replace(FILTER_FUNCTION, "").trim() !== "") return undefined;
  let factor = 1;
  for (const match of filter.matchAll(FILTER_FUNCTION)) {
    const name = match[1]!, raw = match[2]!;
    if (name === "drop-shadow" || name === "grayscale" || name === "sepia" || name === "saturate" || name === "hue-rotate") continue;
    if (name === "blur") {
      const length = /^\s*(-?\d*\.?\d+)(px)?\s*$/u.exec(raw);
      if (!length || Number(length[1]) > 2 || (length[2] === undefined && Number(length[1]) !== 0)) return undefined;
      totals.blur += Math.max(0, Number(length[1]));
      continue;
    }
    const value = filterAmount(raw);
    if (!Number.isFinite(value)) return undefined;
    if (name === "opacity") factor *= Math.min(1, Math.max(0, value));
    else if (name === "brightness") { if (value < 0.5 || value > 1.5) return undefined; totals.brightness *= value; }
    else if (name === "contrast") { if (value < 0.5 || value > 2) return undefined; totals.contrast *= value; }
    else return undefined;
  }
  return factor;
}

/** The `index`-th entry of a computed layer list, repeating the list as CSS does when it is shorter than the image list. */
function layerValue(list: string | undefined, index: number): string | undefined {
  const items = list ? splitList(list) : [];
  return items.length ? items[index % items.length] : undefined;
}

/**
 * Whether a computed `mask-image` list has a layer that is an image: `none, none` is a list of two empty layers, which is no
 * mask at all (measured in Chromium 158: a 0x0 box with it clips nothing, the same as `none`).
 */
function hasMaskLayer(maskImage: string | undefined): boolean {
  if (maskImage === undefined || maskImage === "" || maskImage === "none") return false;
  return splitList(maskImage ?? "none").some((layer) => layer !== "" && layer !== "none");
}

/** Splits on whitespace that is not inside parentheses (`calc(100% - 22px)` stays whole). */
function splitTokens(text: string): string[] {
  const parts: string[] = [];
  let depth = 0, start = -1;
  for (let i = 0; i <= text.length; i++) {
    const c = i < text.length ? text[i]! : " ";
    if (c === "(") depth++;
    else if (c === ")") depth--;
    if (/\s/u.test(c) && depth === 0) { if (start >= 0) { parts.push(text.slice(start, i)); start = -1; } }
    else if (start < 0) start = i;
  }
  return parts;
}

/**
 * The alpha (0..1) of a colour written as `rgb()`/`rgba()` (comma or slash form, as `getComputedStyle` serialises it), hex,
 * `transparent`, `black` or `white`; undefined for anything else (other colour spaces, `currentcolor`, system colours), which
 * the caller reads as "cannot be proven".
 */
function colourAlpha(token: string): number | undefined {
  const text = token.toLowerCase();
  if (text === "transparent") return 0;
  if (text === "black" || text === "white") return 1;
  const hex = /^#([0-9a-f]+)$/u.exec(text)?.[1];
  if (hex) {
    if (hex.length === 3 || hex.length === 6) return 1;
    if (hex.length === 4) return Number.parseInt(hex[3]! + hex[3]!, 16) / 255;
    return hex.length === 8 ? Number.parseInt(hex.slice(6), 16) / 255 : undefined;
  }
  const args = /^rgba?\(([^()]*)\)$/u.exec(text)?.[1];
  if (args === undefined) return undefined;
  const parts = args.includes("/") ? [...args.split("/")[0]!.trim().split(/[\s,]+/u), args.split("/")[1]!.trim()] : args.split(/[\s,]+/u).filter(Boolean);
  if (parts.length === 3) return 1;
  if (parts.length !== 4) return undefined;
  const raw = parts[3]!, value = Number.parseFloat(raw);
  if (!Number.isFinite(value)) return undefined;
  return Math.min(1, Math.max(0, raw.endsWith("%") ? value / 100 : value));
}

/** A stop position in pixels along a gradient line of `length` pixels: `px`, `%`, `0`, or `calc(a ± b)` of those; undefined when unreadable. */
function stopPosition(token: string, length: number): number | undefined {
  const one = (term: string): number | undefined => {
    const m = /^(-?\d*\.?\d+)(px|%)?$/u.exec(term.trim());
    if (!m) return undefined;
    const value = Number.parseFloat(m[1]!);
    if (m[2] === "px") return value;
    if (m[2] === "%") return (value / 100) * length;
    return value === 0 ? 0 : undefined;
  };
  const calc = /^calc\(\s*(-?\d*\.?\d+(?:px|%))\s*([+-])\s*(-?\d*\.?\d+(?:px|%))\s*\)$/u.exec(token);
  if (!calc) return one(token);
  const [a, b] = [one(calc[1]!), one(calc[3]!)];
  return a === undefined || b === undefined ? undefined : calc[2] === "+" ? a + b : a - b;
}

/**
 * The least alpha of a computed `linear-gradient()` mask layer over the part `[from, to]` of the gradient line, in pixels
 * from its start, for a gradient line of `length` pixels (CSS Images 3 §3.1 and §3.4): the stops are resolved as the spec
 * says (missing ends at 0 and 100%, positions never decrease, runs of unpositioned stops spread evenly), the alpha is
 * linear between stops, and a linear function's least value over an interval is at an end or at a stop inside it. Both
 * sides of a hard stop count, so a field that touches one is judged by the worse side. Undefined when the layer is anything
 * this does not read.
 */
function gradientLeast(args: string[], length: number, from: number, to: number): number | undefined {
  const stops: { position: number | undefined; alpha: number }[] = [];
  for (const arg of args) {
    const tokens = splitTokens(arg);
    const alpha = colourAlpha(tokens[0] ?? "");
    if (alpha === undefined || tokens.length > 3) return undefined;
    const positions = tokens.slice(1).map((token) => stopPosition(token, length));
    if (positions.some((p) => p === undefined || !Number.isFinite(p))) return undefined;
    if (positions.length === 0) stops.push({ position: undefined, alpha });
    for (const position of positions) stops.push({ position, alpha });
  }
  if (stops.length < 2) return undefined;
  stops[0]!.position ??= 0;
  stops[stops.length - 1]!.position ??= length;
  let high = Number.NEGATIVE_INFINITY;
  for (const stop of stops) if (stop.position !== undefined) { stop.position = Math.max(stop.position, high); high = stop.position; }
  for (let i = 1; i < stops.length; i++) {
    if (stops[i]!.position !== undefined) continue;
    let j = i;
    while (stops[j]!.position === undefined) j++;
    const lo = stops[i - 1]!.position!, hi = stops[j]!.position!;
    for (let k = i; k < j; k++) stops[k]!.position = lo + ((hi - lo) * (k - i + 1)) / (j - i + 1);
    i = j;
  }
  const at = (t: number): number => {
    const first = stops[0]!, last = stops[stops.length - 1]!;
    if (t <= first.position!) return first.alpha;
    if (t >= last.position!) return last.alpha;
    for (let i = 0; i + 1 < stops.length; i++) {
      const a = stops[i]!, b = stops[i + 1]!;
      if (t >= a.position! && t < b.position!) return a.alpha + ((b.alpha - a.alpha) * (t - a.position!)) / (b.position! - a.position!);
    }
    return last.alpha;
  };
  let least = Math.min(at(from), at(to));
  for (const stop of stops) if (stop.position! >= from && stop.position! <= to) least = Math.min(least, stop.alpha);
  return least;
}

/** The least alpha of one mask layer over the rectangle `[x0, x1] x [y0, y1]` (relative to the box, which is `width` by `height`); undefined when it cannot be proven. */
function layerLeast(image: string, width: number, height: number, x0: number, x1: number, y0: number, y1: number): number | undefined {
  if (image === "none" || image === "") return 0;
  const m = /^linear-gradient\((.*)\)$/su.exec(image);
  if (!m) return undefined;
  const args = splitList(m[1]!);
  let angle = 180;
  const head = args[0]!.trim();
  const named: Record<string, number> = { "to top": 0, "to right": 90, "to bottom": 180, "to left": 270 };
  if (head in named) { angle = named[head]!; args.shift(); }
  else if (/^-?\d*\.?\d+deg$/u.test(head)) { angle = ((Number.parseFloat(head) % 360) + 360) % 360; args.shift(); }
  else if (/^-?\d*\.?\d+(?:turn|rad|grad)$/u.test(head) || /^to\s/u.test(head) || /^in\s/u.test(head)) return undefined;
  // The band is taken on the gradient's own axis only: a vertical fade says nothing about the field's width.
  if (angle === 180 || angle === 0) {
    const band = centralBand(y0, y1);
    if (!band) return undefined;
    return angle === 180 ? gradientLeast(args, height, band[0], band[1]) : gradientLeast(args, height, height - band[1], height - band[0]);
  }
  if (angle === 90 || angle === 270) {
    const band = centralBand(x0, x1);
    if (!band) return undefined;
    return angle === 90 ? gradientLeast(args, width, band[0], band[1]) : gradientLeast(args, width, width - band[1], width - band[0]);
  }
  return undefined;
}

/**
 * How much of a field's edge a mask may fade without refusing the field, in CSS pixels on the gradient axis. Our own scroll
 * fade runs 22 px (or 14 px across) from the edge of its box, and a field that sits against that edge has its first
 * pixels in it: judged over its whole extent such a field is refused although most of it is opaque.
 */
const FIELD_EDGE = 4;

/**
 * The part of the visible extent `[from, to]` of a field on one axis that a mask must let through: the extent inset by
 * `min(FIELD_EDGE, a quarter of it)` at each end, so a field is judged by its middle half or more (exactly half at 8 to 16 px, rising to three quarters at 32 px). Undefined when that band is
 * thinner than `MIN_BOX`, which a field that small is not usable in. This is safe because a mask that hides any point of the
 * band is refused (the band is a lower bound over every point in it), so what passes shows at least `MIN_OPACITY` over all of
 * the band. The band is 50% of a field of 8 to 16 px (a quarter inset at each end), grows from there and reaches 75% only
 * at 32 px or more (4 px inset at each end), so a field is judged over 50% to 75% of its extent; a mask that shows only the field's edges (a few pixels of
 * colour round a hidden middle) hides the band and is refused.
 */
function centralBand(from: number, to: number): [number, number] | undefined {
  const inset = Math.min(FIELD_EDGE, (to - from) / 4);
  const band: [number, number] = [from + inset, to - inset];
  return band[1] - band[0] >= MIN_BOX ? band : undefined;
}

/**
 * A lower bound of how much of the field a mask lets through, from 1 (all) to 0 (none), or undefined when this cannot
 * prove one. It replaces the round-5 rule that refused only the masks it could recognise as empty: a denylist cannot cover
 * CSS Masking (twelve different masks measured in Chromium 158 painted nothing and passed it), so it fails closed. A mask
 * is accepted only in the simple shapes our own UI uses, read from the computed style:
 * - every non-`none` layer is a `linear-gradient()` toward one of the four sides (an angle of 0, 90, 180 or 270 degrees, or
 *   `to top`/`right`/`bottom`/`left`) with colours `rgb()`, `rgba()`, hex, `transparent`, `black` or `white` and stops in
 *   `px`, `%` or `calc(% ± px)`; no `url()`, `image-set()`, radial or conic layer, other colour space or interpolation;
 * - `mask-size: auto` or `100% 100%` (a gradient has no size of its own, so `auto` is the whole box, as `100% 100%` is),
 *   `mask-position: 0% 0%` or `0px 0px` (Chromium 158 serialises `0 0` as `0px 0px` and `left top` as `0% 0%`), `mask-clip`
 *   and `mask-origin: border-box`, and `mask-mode` of `match-source` or `alpha`; `mask-repeat` is free because a tile the
 *   size of the box at the origin is the whole box;
 * - no `-webkit-mask-box-image` (or `-source`); the rectangles are viewport boxes while the stops are in the box's own
 *   coordinates, so `drawn` refuses a mask under any ancestor that changes that space (see `warpsSpace`);
 * - several layers are folded from the bottom up by `mask-composite`: `add` keeps the larger bound (the union is at least
 *   as opaque as either layer) and `intersect` multiplies them (the product of two least values is at most the least of the
 *   product); `subtract` and `exclude` cannot be bounded and are refused.
 * The bound is taken over the central band of the part of the field that is still visible (`field`), mapped into the masked
 * box: see `centralBand`.
 * Called only for a box that has a mask, so an unmasked page pays nothing.
 */
function maskLeastAlpha(css: StyleView, own: Box, field: Edges): number | undefined {
  if (isSet(css.webkitMaskBoxImage) || isSet(css.webkitMaskBoxImageSource)) return undefined;
  const images = css.maskImage && css.maskImage !== "none" ? splitList(css.maskImage) : [];
  const x0 = Math.max(field.left, own.left) - own.left, x1 = Math.min(field.right, own.left + own.width) - own.left;
  const y0 = Math.max(field.top, own.top) - own.top, y1 = Math.min(field.bottom, own.top + own.height) - own.top;
  // Nothing of the field lies in the mask's box: the mask paints nothing over it, and a hit test would still find it.
  if (x1 <= x0 || y1 <= y0) return 0;
  const bounds: number[] = [];
  for (const [index, image] of images.entries()) {
    const only = (list: string | undefined, ...ok: string[]) => list === undefined || ok.includes(layerValue(list, index)!);
    if (image === "none") { bounds.push(0); continue; }
    if (!only(css.maskSize, "auto", "auto auto", "100% 100%") || !only(css.maskPosition, "0% 0%", "0px 0px") || !only(css.maskClip, "border-box") ||
      !only(css.maskOrigin, "border-box") || !only(css.maskMode, "match-source", "alpha")) return undefined;
    const least = layerLeast(image, own.width, own.height, x0, x1, y0, y1);
    if (least === undefined) return undefined;
    bounds.push(least);
  }
  // Layer 0 is the topmost; its `mask-composite` says how it combines with everything below it (CSS Masking 1 §6.3).
  let bound = bounds[bounds.length - 1] ?? 1;
  for (let i = bounds.length - 2; i >= 0; i--) {
    const composite = layerValue(css.maskComposite, i) ?? "add";
    if (composite === "add") bound = Math.max(bound, bounds[i]!);
    else if (composite === "intersect") bound *= bounds[i]!;
    else return undefined;
  }
  return bound;
}

/**
 * Whether a box changes the coordinate space its contents are painted in, so that a viewport rectangle (what
 * `getBoundingClientRect` returns) is no longer in the same units or orientation as a gradient stop of a mask below it.
 * A mask's stops are in the masked box's own coordinates, while the field's rectangle is in the viewport, so the two agree
 * only when nothing from the masked box up changes the space:
 * - `transform`, `rotate`, `scale` and `translate` (CSS Transforms 2 §2 and §9; the individual properties leave the
 *   computed `transform` at `none`), which flip, rotate and scale it;
 * - `offset-path` other than `none` (Motion Path 1 §2.1), which places and turns a box by `offset-rotate` while the
 *   computed `transform`, `rotate` and `scale` stay `none`;
 * - `zoom` other than 1 (CSS Viewport 1 `zoom`, standardised), which scales a box's lengths, so `getBoundingClientRect` is
 *   in zoomed pixels while the computed stops are in specified ones. Chromium 158 computes `zoom` for each element, so every
 *   box on the way up is asked and the effective zoom needs no layout read;
 * - `perspective` other than `none` (Transforms 2 §"perspective"), which scales a descendant moved along z.
 * Measured in Chromium 158: every one of them painted a field under a mask nothing while the rectangles said it was seen.
 */
function warpsSpace(css: StyleView): boolean {
  return isSet(css.transform) || isSet(css.rotate) || isSet(css.scale) || isSet(css.translate) || isSet(css.offsetPath) ||
    isSet(css.perspective) || isZoomed(css);
}

/** The SVG namespace, the one that marks an element a `viewBox` may scale. */
const SVG_NAMESPACE = "http://www.w3.org/2000/svg";

/**
 * Whether the box's own `zoom` is other than 1. Unlike the other properties of `warpsSpace` it keeps scaling through the top
 * layer: a `<dialog>` or popover is drawn outside its ancestors' transforms, yet inside their zoom (measured in Chromium 158:
 * `div{zoom:2} > dialog`, `html{zoom:2}` and `body{zoom:2}` each scale a modal and a popover, and the top-layer box's computed
 * zoom reads 1), so `drawn` asks every ancestor above a top-layer box too, up to `html`, when a mask is below.
 */
function isZoomed(css: StyleView): boolean {
  return css.zoom !== undefined && css.zoom !== "" && css.zoom !== "1";
}

/**
 * The window and document a field lives in, as far as the fill uses them: computed styles for the paint rule, the viewport and
 * scroll position, and the hit test. Tests pass small fakes.
 */
export interface PageDocument {
    readonly defaultView?: {
      readonly scrollX: number; readonly scrollY: number; readonly innerWidth?: number; readonly innerHeight?: number;
      getComputedStyle?(element: never, pseudo?: string): StyleView;
      scrollTo?(options: { left: number; top: number; behavior: "instant" }): void;
      scrollBy?(options: { left: number; top: number; behavior: "instant" }): void;
    } | null;
    /** The root and the body, whose overflow is the viewport's (CSS Overflow 3 §3.3). */
    readonly documentElement?: Ancestor | null;
    readonly body?: Ancestor | null;
    /** The layout viewport's size without scrollbars, when the document gives it: `innerWidth` and `innerHeight` include them. */
    readonly scrollingElement?: { readonly clientWidth: number; readonly clientHeight: number } | null;
    /** The document's focused element (retargeted to a shadow host); the write path follows it down with `deepActive`. */
    readonly activeElement?: unknown;
    /** The topmost element at a point, or null outside the viewport; `pointer-events: none` ones are skipped. A shadow host is answered for its whole tree. */
    elementFromPoint?(x: number, y: number): unknown;
    /** Every element under a point, topmost first; asked only when a label of the field is the topmost, to see what lies between the label and the field (see `coverOver`). */
    elementsFromPoint?(x: number, y: number): unknown[];
    /** Makes a range, to find where a label's text is drawn (see `textAt`). */
    createRange?(): { selectNodeContents(node: unknown): void; getClientRects(): ArrayLike<Box & { right: number; bottom: number }> };
  }

/**
 * The parts of a field or one of its ancestors that the visibility rule walks. A real `Element` has all of them; tests
 * pass small fakes. The walk crosses from a shadow root to its host through `getRootNode().host`.
 */
export interface Ancestor {
  readonly tagName?: string;
  /** The element's namespace: refuses an SVG element above a mask (see `drawn`) and tells an HTML element from another (see `elementName`). */
  readonly namespaceURI?: string | null;
  /** The element's name without a prefix; `tagName` of `createElementNS(XHTML, "a:div")` is `A:DIV` and this is `div`. */
  readonly localName?: string;
  readonly parentElement?: Ancestor | null;
  /** Child nodes, read only to find a label's own text (see `textAt`). */
  readonly childNodes?: ArrayLike<{ readonly nodeType: number; readonly data?: string }>;
  /** The document the element is in; its `createRange` finds where a label's text is drawn. */
  readonly ownerDocument?: PageDocument | null;
  /** The `<slot>` a light-DOM element is drawn in, when it is slotted into an open shadow tree. */
  readonly assignedSlot?: Ancestor | null;
  /** The element's open shadow root; absent for a closed one, which only the extension's opener can reach. */
  readonly shadowRoot?: unknown;
  getRootNode?(): unknown;
  /** The layout size without any transform, read only to tell how much a label's transforms scale it (see `labelsOf`). */
  readonly offsetWidth?: number;
  readonly offsetHeight?: number;
  hasAttribute?(name: string): boolean;
  /** Used only to ask whether the element is in the top layer (`:modal`, `:popover-open`). */
  matches?(selector: string): boolean;
  getBoundingClientRect(): Box;
}

/** The parts of an input the finder reads. A real `HTMLInputElement` has all of them; tests pass small fakes. */
export interface FieldElement extends Ancestor {
  readonly type: string;
  readonly disabled: boolean;
  readonly readOnly: boolean;
  readonly isConnected: boolean;
  readonly form: object | null;
  readonly maxLength: number;
  readonly labels?: ArrayLike<{ readonly textContent: string | null }> | null;
  getAttribute(name: string): string | null;
  /** Present in current browsers; a field it says is hidden is skipped. */
  checkVisibility?(options?: { checkOpacity?: boolean; checkVisibilityCSS?: boolean; contentVisibilityAuto?: boolean }): boolean;
  /**
   * The field's window and document: computed styles for the paint rule, the viewport and scroll position, and the hit
   * test (`elementFromPoint`), which is how the browser itself says whether the field is where a person could click it.
   */
  readonly ownerDocument?: PageDocument | null;
  dispatchEvent(event: Event): boolean;
  focus?(options?: { preventScroll?: boolean }): void;
}

/** A place to search: the document or a shadow root. */
export interface SearchRoot {
  querySelectorAll(selector: string): ArrayLike<unknown>;
  readonly activeElement?: unknown;
}

/** How the finder reaches into a shadow root, including a closed one when the browser allows it. */
export type ShadowOpener = (element: unknown) => SearchRoot | null | undefined;

/** One form as found: its fields by kind. A split one-time code (one box per digit) is several elements in order. */
export interface FoundForm {
  readonly username?: FieldElement;
  readonly password?: FieldElement;
  readonly otp?: readonly FieldElement[];
  /** True when the focused field is in this form; such a form is chosen first. */
  readonly focused: boolean;
}

/** Input types a login field can have. Everything else (checkbox, hidden, submit, search, file, …) is skipped. */
const TEXT_TYPES = new Set(["", "text", "email", "tel", "password", "number"]);

/** Hints that a field takes a one-time code. Matched on the field's own words, never on its value. */
const OTP_HINT = /one.?time|\botp\b|totp|2fa|two.?factor|\bmfa\b|verif\w*.?code|security.?code|auth\w*.?code|passcode|\btoken\b|\bcode\b/u;
/** Words that make a "code" field something else: a postcode, a promotion, a country dialling code. */
const NOT_OTP_HINT = /zip|post|promo|coupon|voucher|gift|country|area|dial|captcha|referr?al|discount/u;
/** Hints that a field takes the account's name. */
const USER_HINT = /user|login|e-?mail|account|identifier|\bid\b|phone|mobile|handle|nickname|\buid\b/u;
/** Hints that a text field is not part of a login at all. */
const NOT_USER_HINT = /search|query|captcha|coupon|promo|first.?name|last.?name|surname|address|city/u;

/** Words that mark a field as an email field, after `hintWords` has split "emailAddress" and "e-mail" into plain words. */
const EMAIL_HINT = /\be ?mail\b/u;

/** The `autocomplete` tokens of a field, lower case. */
function autocompleteTokens(element: FieldElement): string[] {
  return (element.getAttribute("autocomplete") ?? "").toLowerCase().split(/\s+/u).filter(Boolean);
}

/** The words a field says about itself, lower case: name, id, label, placeholder, accessible name. Never its value. */
function hintWords(element: FieldElement): string {
  const words = ["name", "id", "placeholder", "aria-label", "title"].map((name) => element.getAttribute(name) ?? "");
  for (const label of Array.from(element.labels ?? [])) words.push(label.textContent ?? "");
  // Split camelCase and snake_case so "userName" and "otp_code" read as words.
  return words.join(" ").replace(/([a-z])([A-Z])/gu, "$1 $2").replace(/[_\-]+/gu, " ").toLowerCase();
}

/** The smallest field, in CSS pixels each way, that a person could see and click. */
const MIN_BOX = 4;

/**
 * The least opacity, multiplied down the ancestors, at which a field still counts as seen. The browser's own check only
 * catches exactly 0; a trap at 0.01 is as invisible to a person and must not get a password.
 */
const MIN_OPACITY = 0.1;

/** A rectangle by its edges: the visible part of a box, or the part of it the hit test probes. */
interface Edges { left: number; top: number; right: number; bottom: number }

/** What the closed-root lookup needs of a `<slot>`: the elements assigned to it. */
interface SlotLike {
  assignedElements?(options?: { flatten?: boolean }): unknown[];
}

/**
 * The `<slot>` in a closed shadow root of `host` that `node` is drawn in, or undefined. The browser reports no
 * `assignedSlot` for a node slotted into a closed root, so the root is opened through `openShadow` (the extension's
 * `openOrClosedShadowRoot`) and its slots are asked. A slot that holds the node directly wins over one that holds it only
 * through nested slots (`flatten`), since the nearest slot is the box the node is drawn in. Named and default slots both
 * count.
 */
function closedSlotOf(node: Ancestor, host: Ancestor, openShadow: ShadowOpener): Ancestor | undefined {
  const shadow = openShadow(host);
  if (!shadow) return undefined;
  const slots = Array.from(shadow.querySelectorAll("slot")) as (Ancestor & SlotLike)[];
  for (const flatten of [false, true]) {
    const found = slots.find((slot) => slot.assignedElements?.({ flatten }).includes(node));
    if (found) return found;
  }
  return undefined;
}

/**
 * The element's parent as it is drawn: the slot it is assigned to when it is slotted into a shadow tree (so the boxes
 * around the slot clip and fade it), else its parent element, crossing out of a shadow root to its host; undefined at
 * the top. A closed shadow root reports no assigned slot (`assignedSlot` is null), so when the parent is a shadow host
 * whose root has no public handle, the slot is found through `openShadow`. Without an opener that can open closed roots
 * (a test, or a browser that has none) a field slotted into a closed root is walked by its light-DOM parents only, and
 * the boxes around its slot are not seen.
 */
function parentOf(node: Ancestor, openShadow: ShadowOpener): Ancestor | undefined {
  if (node.assignedSlot) return node.assignedSlot;
  if (node.parentElement) {
    const host = node.parentElement;
    // Only an element that could host a shadow root is asked: the opener is a call into the extension's API, and most of a page
    // (`a`, `li`, `td`, `input`, ...) cannot have a shadow root, so its children are never slotted into one.
    if (node.assignedSlot === null && !host.shadowRoot && canHostShadow(elementName(host))) {
      const slot = closedSlotOf(node, host, openShadow);
      if (slot) return slot;
    }
    return host;
  }
  const root = node.getRootNode?.() as { host?: Ancestor } | undefined;
  return root?.host ?? undefined;
}

/**
 * An opener that asks the browser once per element, for the length of one scan only. The visibility walk meets the same
 * ancestors for every field of a form, and each ask to open a closed root is a call into the extension's API.
 *
 * The answer is a fact about the page at one instant, and any page event can change it: an `input` listener may attach a
 * closed root with a clipping wrapper around a `<slot>`. So a memo must never outlive code that fires events. `findForms`
 * fires none and builds one per scan; `fillPage` builds none, because `writeValue` runs the page's own handlers between
 * its checks (#830, D491).
 */
function memoOpener(openShadow: ShadowOpener): ShadowOpener {
  const seen = new WeakMap<object, SearchRoot | null | undefined>();
  return (element) => {
    if (typeof element !== "object" || element === null) return openShadow(element);
    if (!seen.has(element)) seen.set(element, openShadow(element));
    return seen.get(element);
  };
}

/**
 * Whether the element is in the top layer: an open modal dialog (`:modal`) or an open popover (`:popover-open`). Such an
 * element is drawn outside its ancestors' containing blocks, transforms, paint containment, overflow clips and opacity
 * (CSS Position 4, top layer), so the ancestors above it say nothing about what a person sees. Only a box positioned
 * `fixed` or `absolute` can be in the top layer (a static or relative one computes to `absolute`), so the selector match
 * runs only for those. A browser that does not know one of the pseudo-classes throws on it, so each is asked alone and a
 * throw means no.
 */
function inTopLayer(node: Ancestor, css: StyleView): boolean {
  if (css.position !== "fixed" && css.position !== "absolute") return false;
  for (const selector of [":modal", ":popover-open"]) {
    try { if (node.matches?.(selector)) return true; } catch { /* this browser lacks the pseudo-class */ }
  }
  return false;
}

/**
 * The tag names (upper case, as an HTML document reports them, and lower case for an XML one) of the built-in elements that `attachShadow()` accepts, besides any valid custom element name
 * (HTML Standard §4.13.2 "valid shadow host name": the custom element names, and `article`, `aside`, `blockquote`, `body`,
 * `div`, `footer`, `h1` to `h6`, `header`, `main`, `nav`, `p`, `section` and `span`). Measured in Chromium 158: `attachShadow`
 * throws on every other tag, so no element of another tag has an open root, and the extension's `openOrClosedShadowRoot` has
 * no closed one to return for it.
 */
const SHADOW_HOST_TAGS = new Set(["ARTICLE", "ASIDE", "BLOCKQUOTE", "BODY", "DIV", "FOOTER", "H1", "H2", "H3", "H4", "H5", "H6", "HEADER", "MAIN", "NAV", "P", "SECTION", "SPAN"].flatMap((tag) => [tag, tag.toLowerCase()]));

/** The HTML namespace, the only one whose elements the finder reads by name. */
const XHTML_NAMESPACE = "http://www.w3.org/1999/xhtml";

/**
 * What an element is called, for deciding what it is: its `localName` when it is in the HTML namespace, `null` when it is in
 * another namespace (an SVG `<dialog>` is not an `HTMLDialogElement`, and only HTML elements can host a shadow root, DOM
 * §4.10), and `undefined` for a node that says nothing about itself. The prefix is no part of it: `createElementNS(XHTML,
 * "a:div")` has `tagName` `A:DIV` and `localName` `div`, is an `HTMLDivElement` and can attach a shadow root, so a check on
 * `tagName` missed it. A test's fake has only `tagName`, which is lowercased to match. The name is not lowercased for a real
 * element: HTML interfaces are chosen by the exact local name, so `createElementNS(XHTML, "DIV")` is an unknown element.
 * (Measured in Chromium 158 over 10,003 elements, p50 of 15 runs: `localName` with `namespaceURI` 0.7 ms, `tagName` 0.8 ms and
 * `instanceof HTMLDialogElement` 0.6 ms, so the cost does not decide. For a real element the interface follows from the namespace
 * and the local name, so the name test and `instanceof` give the same answer; the name decides because it also works on a
 * test's fake and needs no interface of the page's realm. The page is not asked about dialogs: the focus gate asks the browser.)
 */
function elementName(node: { tagName?: string; localName?: string; namespaceURI?: string | null }): string | null | undefined {
  return isHtmlNode(node) ? localNameOf(node) : null;
}

/** The unprefixed name as the page wrote it (a fake's lowercased `tagName`), with no namespace read; see `elementName`. */
function localNameOf(node: { tagName?: string; localName?: string }): string | undefined {
  return node.localName ?? node.tagName?.toLowerCase();
}

/** Whether the node is in the HTML namespace (or says nothing about one, as a fake does). */
function isHtmlNode(node: { namespaceURI?: string | null }): boolean {
  return node.namespaceURI === undefined || node.namespaceURI === XHTML_NAMESPACE;
}

/**
 * Whether an element could have a shadow root, from its name alone (see `elementName`): in the HTML namespace and one of `SHADOW_HOST_TAGS`, or a name with a hyphen (every
 * valid custom element name has one; this also lets through a few reserved hyphenated names, which is the safe side). A node
 * with no tag name (a test's fake) is asked. The walks use it to skip the opener, a call into the extension's API for a closed
 * root, for the `input`, `a`, `li` and `td` elements that make up most of a page.
 */
function canHostShadow(tag: string | null | undefined): boolean {
  if (tag === undefined) return true;
  if (tag === null) return false;
  return SHADOW_HOST_TAGS.has(tag) || tag.includes("-");
}

/**
 * The topmost element a person's pointer would reach at a point, followed down through shadow roots (HTML §4.13 and CSSOM
 * View §6 `elementFromPoint`). The document answers a shadow host for everything inside its tree, so the host is asked
 * (through `openShadow`, so closed roots too) until the answer is not a host any more. Measured in Chromium 158: a shadow
 * root's own `elementFromPoint` answers the topmost element there, including an element outside the root that covers the host,
 * so a cover is seen from the root as well as from the document; `pointer-events: none` elements are in neither. A modal dialog's backdrop
 * or an inert subtree answers instead of a blocked field, which is how a modal needs no walk of its own.
 */
function topAt(doc: PageDocument, x: number, y: number, openShadow: ShadowOpener): unknown {
  let top = doc.elementFromPoint?.(x, y);
  // Nested hosts are bounded by the page's own depth; the guard only stops a hostile cycle.
  for (let depth = 0; top && depth < 64; depth++) {
    const root = canHostShadow(elementName(top as Ancestor)) ? (openShadow(top) as { elementFromPoint?(x: number, y: number): unknown } | null | undefined) : undefined;
    const next = root?.elementFromPoint?.(x, y);
    if (!next || next === top) break;
    top = next;
  }
  return top;
}

/** How many random numbers one hit test draws: an x and a y for the middle and for each of the four quadrants, and an x for each of the four edge rows. */
const PROBE_DRAWS = 14;

/**
 * The draw of one hit test, refilled from `crypto.getRandomValues` for each field and read as fractions of 2^32. The points are
 * random on purpose: a hostile page can only leave pinholes in a cover at places it knows, and a fixed set of public points (the
 * middle and the corners) tells it where (#830, D491). One buffer is kept for the module, and one call fills the whole set, so a
 * field allocates nothing. Nothing reads it while the page's code can run: a hit test asks the browser for geometry only.
 */
const PROBE_DRAW = new Uint32Array(PROBE_DRAWS);

/**
 * The tags whose boxes draw something of their own whatever their style says: replaced content (`img`, `canvas`, `video`,
 * `iframe`, `object`, `embed`, `picture`, `audio` controls), SVG roots, and form controls and other widgets with their own chrome. A label of one
 * of these tags counts as ink against the label budget (see `paintsOwnBox`).
 */
const DRAWN_TAGS = new Set(["img", "svg", "canvas", "iframe", "frame", "video", "audio", "object", "embed", "picture", "input", "textarea", "select", "button", "meter", "progress"]);

/** The two pseudo-elements that can draw a box of their own over a field. */
const PSEUDOS = ["::before", "::after"] as const;

/** Reads the computed style of an element, or of one of its pseudo-elements (see `styleReader`). */
type StyleReader = (node: Ancestor, pseudo?: (typeof PSEUDOS)[number]) => StyleView;

/**
 * A reader of computed styles that asks the browser once per element and pseudo-element for as long as it lives (#830, D491).
 * One hit test probes nine points, and the same wrapper above the field was asked for its style, and for `::before` and
 * `::after`, at every one. The reader belongs to a single `hitsField` call and is dropped with it: a style is a fact about the
 * page at one instant, and a page event can change it, so nothing here may outlive code that fires events (see `memoOpener`).
 */
function styleReader(view: NonNullable<PageDocument["defaultView"]>): StyleReader {
  // Made by the first read: a field with nothing above it (the common case) asks for no style at all.
  let seen: Map<Ancestor, Partial<Record<"self" | (typeof PSEUDOS)[number], StyleView>>> | undefined;
  return (node, pseudo) => {
    seen ??= new Map();
    let entry = seen.get(node);
    if (!entry) seen.set(node, entry = {});
    const key = pseudo ?? "self";
    return entry[key] ??= pseudo ? view.getComputedStyle!(node as never, pseudo) : view.getComputedStyle!(node as never);
  };
}

/** A computed length such as `0px` or `2.5px` as a number; NaN for anything that is not one (so "cannot tell" reads as painted). */
const pixels = (value: string | undefined): number => (value === undefined ? 0 : Number.parseFloat(value));

/**
 * Whether the element draws any text under the point `(x, y)`: one of its own non-blank text nodes has a line box there. The box
 * is the text's, not the element's, so a floating label that sits in the corner of a field does not count for a point elsewhere.
 * Without `childNodes` or `createRange` (a fake) it cannot tell, and says yes.
 */
function textAt(node: Ancestor, x: number, y: number): boolean {
  const make = node.ownerDocument?.createRange?.bind(node.ownerDocument), children = node.childNodes;
  if (!make || !children) return true;
  for (let i = 0; i < children.length; i++) {
    const child = children[i]!;
    if (child.nodeType !== 3 || !/\S/u.test(child.data ?? "")) continue;
    const range = make();
    range.selectNodeContents(child);
    const rects = range.getClientRects();
    for (let j = 0; j < rects.length; j++) if (x >= rects[j]!.left && x <= rects[j]!.right && y >= rects[j]!.top && y <= rects[j]!.bottom) return true;
  }
  return false;
}

/** How a probe point came out: the field is on top, only a label's text is over it, or something else is. */
type Verdict = "hit" | "soft" | "cover";

/**
 * How many of the nine probe points may be under a label's text alone (a floating label) before the field is refused. Three: a
 * small label set into the field's top left corner is met by the middle probe, the upper left quadrant and the left top edge row
 * (the edge row moved in to 6 px, where such a label's line box begins), and an unlabelled label span like that is filled. Text
 * is no opaque cover; a run of solid block characters over the field is met by all nine points.
 */
const SOFT_POINTS = 3;

/**
 * How much of a field the labels the page ties to it (`<label for>`, or a label that wraps it) may paint over before they stop
 * counting as part of it, as a share of the field's area (#830, D491). A floating label, a label pill over the top border and the
 * white pad a design system draws behind a label's text are all painted over the field by the page's own label, and refusing every
 * one of them refused real logins. A label that paints most of the field is a cover whatever it is called, so the rule is a budget:
 * every label's painted box together, 35%. At 35% a person still sees nearly two thirds of the field (more than the least this
 * file asks of a field's own box, half of each axis) and a field is still found by its position; a full-size label, one of 36% and
 * a few of 30% each all stay refused. The budget is for ink; a label's own text has its own (see `LABEL_TEXT_SHARE`).
 */
const LABEL_INK_SHARE = 0.35;

/**
 * How much of a field the line boxes of its labels' text may cover before that text stops counting as part of the field: 60% of
 * its area. Text is judged apart from ink because a floating label that spans a long placeholder is wide but is only glyphs, and
 * the line box (the rectangle a range reports) is a generous bound of where glyphs are drawn. A run of solid block characters
 * over the whole field is still refused, and at 60% a person still sees two fifths of the field.
 */
const LABEL_TEXT_SHARE = 0.6;

/** How the labels of one field are judged during one hit test: whether they count as part of the field, by ink and by text. */
interface LabelJudge {
  /** Whether `node` is one of the field's labels. */
  has(node: unknown): boolean;
  /** Whether the labels' painted boxes (their own and their pseudo-elements') together stay inside `LABEL_INK_SHARE`. */
  readonly inkFits: boolean;
  /** Whether the labels' text line boxes together stay inside `LABEL_TEXT_SHARE`. */
  readonly textFits: boolean;
}

/** The area of the part of `rect` inside `box`, in square pixels. */
function overlap(rect: Box, box: Edges): number {
  const width = Math.min(rect.left + rect.width, box.right) - Math.max(rect.left, box.left);
  const height = Math.min(rect.top + rect.height, box.bottom) - Math.max(rect.top, box.top);
  return width > 0 && height > 0 ? width * height : 0;
}

/**
 * The computed `display` values whose box honours `overflow`, so a clip on it really bounds what it draws. This is an allowlist on
 * purpose: `inline`, `contents`, a table's inner boxes (`table-row` and friends), `table` itself, ruby and any value a later engine
 * adds all ignore or bend `overflow`, and one we do not know about must count as no clip rather than as a bound (#830, D491).
 */
const CLIPPING_DISPLAYS: ReadonlySet<string> = new Set([
  "block",
  "inline-block",
  "flow-root",
  "flex",
  "inline-flex",
  "grid",
  "inline-grid",
  "list-item",
]);

/**
 * Whether a box with these computed values draws nothing outside its own padding box: its display is one that honours `overflow`
 * (see `CLIPPING_DISPLAYS`) and both axes are `hidden`, or `clip` with no `overflow-clip-margin` (a margin lets `clip` draw as far
 * past the box as the page likes). A value this cannot read is no clip.
 */
function clipsContent(css: StyleView): boolean {
  if (css.display === undefined || !CLIPPING_DISPLAYS.has(css.display)) return false;
  const clips = (value: string | undefined): boolean => value === "hidden" || (value === "clip" && pixels(css.overflowClipMargin) === 0);
  return clips(css.overflowX) && clips(css.overflowY);
}

/** A computed length as a number, NaN when the page gave none (`auto`, or nothing): "cannot tell" is read as the whole field. */
const lengthOrNaN = (value: string | undefined): number => (value === undefined ? Number.NaN : Number.parseFloat(value));

/**
 * The labels of a field, judged against its box once per hit test (see `LABEL_INK_SHARE`). Every label's painted box counts
 * toward one budget: a label's own box when it draws one (a background, an image, a shadow, an outline: see `paintsOwnBox`), and each of its `::before` and `::after` that
 * has content, bounded by the size the browser computed for it (its width and height with padding and border) scaled by what
 * the label's transforms and its ancestors' do to it (the label's painted size over its layout size). A pseudo-element whose
 * size is not a length, or a label this cannot measure, counts as the whole field. Text is bounded apart, by the line boxes of the
 * labels' own text nodes. Computed lazily by the first label that is met, so a page whose fields have no label above them pays
 * nothing, and dropped with the hit test.
 */
function labelsOf(element: FieldElement, doc: PageDocument, box: Edges, read: StyleReader, openShadow: ShadowOpener): LabelJudge {
  // `labels` builds a list from the page's tree on every read, so it is read by the first label that is asked about, not before.
  let known: Ancestor[] | undefined;
  const all = (): Ancestor[] => known ??= Array.from(element.labels ?? []) as unknown as Ancestor[];
  const area = Math.max(1, (box.right - box.left) * (box.bottom - box.top));
  let ink: number | undefined, text: number | undefined;
  const measure = (): void => {
    ink = 0; text = 0;
    /** True once the ink passes the budget, after marking the text as over its budget too, since the field is refused whatever it says. */
    const tipped = (): boolean => { if (ink! <= LABEL_INK_SHARE) return false; text = Number.POSITIVE_INFINITY; return true; };
    for (const label of all()) {
      // Past the budget the field is refused whatever the rest say (and the text is never asked, see `coverOver`), so a page with
      // thousands of labels tied to one field costs the work of the few that tip the budget, not of every one of them. The check
      // follows each step that adds ink, so the label that tips the budget does not pay for its pseudo-elements or its line boxes.
      if (tipped()) return;
      if (!label.getBoundingClientRect) { ink += 1; text += 1; continue; }
      const rect = label.getBoundingClientRect(), css = read(label);
      // Read only when a border is painted: the label's own style and its ancestors' are walked then, and not otherwise.
      const warped = (): boolean => {
        for (let node: Ancestor | undefined = label; node; node = parentOf(node, openShadow)) if (warpsSpace(read(node))) return true;
        return false;
      };
      ink += paintedInk(label, css, rect, box, warped) / area;
      if (tipped()) return;
      // Set by a pseudo-element that is in the label's flow while the label clips what is inside it: the label's own box bounds it.
      let boundedByLabel = false;
      for (const pseudo of PSEUDOS) {
        const own = read(label, pseudo), content = own.content;
        if (content === undefined || content === "none" || content === "normal") continue;
        // A border image fills and spreads (its outset) over any area, whatever the pseudo-element's size says (Neon r6 P1-2).
        if (isSet(own.borderImageSource)) { ink += 1; continue; }
        // A pseudo-element with a transform, scale, zoom or motion path of its own is drawn in space the label's size ratio does not
        // describe, so its computed size says nothing about what it paints: it counts as the whole field.
        if (warpsSpace(own)) { ink += 1; continue; }
        if (content !== '""' && content !== "''") {
          // Anything but an empty string is drawn at a size its box does not give (a 0 x 0 box paints 40 px glyphs over visible
          // overflow, and a page's font can make an asterisk as big as it likes), so it is the whole field, with two exceptions where
          // something that clips bounds what is drawn (Neon r6 P2-4). A pseudo-element that clips its own content draws nothing
          // outside its box, which is counted below. An in-flow one (not positioned out of its place) in a label that clips what is
          // inside it draws nothing outside the label's box, and the label's box is its bound. Real labels set a required mark,
          // a colon or an icon glyph this way. Anything else, such as a visible overflow, stays the whole field.
          if (clipsContent(own)) { /* counted by its own box, below */ }
          else if ((own.position === "static" || own.position === "relative") && clipsContent(css)) { boundedByLabel = true; continue; }
          else { ink += 1; continue; }
        }
        const box2 = (lengthOrNaN(own.width) + pixels(own.paddingLeft) + pixels(own.paddingRight) + pixels(own.borderLeftWidth) + pixels(own.borderRightWidth)) *
          (lengthOrNaN(own.height) + pixels(own.paddingTop) + pixels(own.paddingBottom) + pixels(own.borderTopWidth) + pixels(own.borderBottomWidth));
        const { offsetWidth, offsetHeight } = label;
        const scale = offsetWidth && offsetHeight && offsetWidth > 0 && offsetHeight > 0 ? (rect.width / offsetWidth) * (rect.height / offsetHeight) : Number.NaN;
        ink += Number.isFinite(box2 * scale) ? (box2 * scale) / area : 1;
      }
      // Once for the label however many of its pseudo-elements are in its flow: the label's rectangle is already in the viewport's space.
      if (boundedByLabel) ink += overlap(rect, box) / area;
      if (tipped()) return;
      text += textShare(label, doc, box) / area;
    }
  };
  // A set, made on the first question: a page may tie thousands of labels to one field, and the stack at a point can be as long.
  let members: Set<Ancestor> | undefined;
  return {
    has: (node) => (members ??= new Set(all())).has(node as Ancestor),
    get inkFits() { if (ink === undefined) measure(); return ink! <= LABEL_INK_SHARE; },
    get textFits() { if (text === undefined) measure(); return text! <= LABEL_TEXT_SHARE; },
  };
}

/** The area of the line boxes of a label's own text nodes inside `box`; the whole of `box` when the page cannot be asked where the text is. */
function textShare(label: Ancestor, doc: PageDocument, box: Edges): number {
  const make = doc.createRange?.bind(doc), children = label.childNodes;
  if (!make || !children) return (box.right - box.left) * (box.bottom - box.top);
  let total = 0;
  for (let i = 0; i < children.length; i++) {
    const child = children[i]!;
    if (child.nodeType !== 3 || !/\S/u.test(child.data ?? "")) continue;
    const range = make();
    range.selectNodeContents(child);
    const rects = range.getClientRects();
    for (let j = 0; j < rects.length; j++) total += overlap(rects[j]!, box);
  }
  return total;
}

/**
 * How much of `box`, in square pixels, the painted border ring of a label covers: the part of the label's own rectangle (`rect`,
 * after its transforms) inside `box` that is not inside its padding edge, counting only the sides whose border is painted (a width
 * above 0, a style other than `none` or `hidden`, a colour that is not fully transparent). The widths are scaled by what the label's
 * transforms do to it, the way a pseudo-element's size is (see `labelsOf`). A width or a colour this cannot read, or a scale it
 * cannot tell, counts the whole rectangle. It fails closed, counting the whole field, for a border image of any kind and for a
 * painted border on a label that `warped` says sits in warped space (#830, D491, Neon r5 P1-3, P1-4).
 */
function borderInk(node: Ancestor, css: StyleView, rect: Box, box: Edges, warped: () => boolean): number {
  const everything = (box.right - box.left) * (box.bottom - box.top);
  // A border image's width, fill and outset can paint the whole box with a border of 0 or 1 px, so any image counts as the whole field.
  if (isSet(css.borderImageSource)) return everything;
  /** The width of one side's border when it is painted, 0 when it is not, NaN when this cannot tell. */
  const painted = (width: string | undefined, style: string | undefined, colour: string | undefined): number => {
    const size = width === undefined ? 0 : Number.parseFloat(width);
    if (size === 0) return 0;
    if (style === "none" || style === "hidden") return 0;
    return colourAlpha(colour ?? "transparent") === 0 ? 0 : size;
  };
  const top = painted(css.borderTopWidth, css.borderTopStyle, css.borderTopColor), bottom = painted(css.borderBottomWidth, css.borderBottomStyle, css.borderBottomColor);
  const right = painted(css.borderRightWidth, css.borderRightStyle, css.borderRightColor), left = painted(css.borderLeftWidth, css.borderLeftStyle, css.borderLeftColor);
  if (top === 0 && bottom === 0 && right === 0 && left === 0) return 0;
  // A flipped or rotated border no longer lines up with its sides, in the label's own space or an ancestor's.
  if (warped()) return everything;
  const { offsetWidth, offsetHeight } = node;
  const sx = offsetWidth && offsetWidth > 0 ? rect.width / offsetWidth : Number.NaN;
  const sy = offsetHeight && offsetHeight > 0 ? rect.height / offsetHeight : Number.NaN;
  const whole = overlap(rect, box);
  if (![top, bottom, right, left, sx, sy].every(Number.isFinite)) return whole;
  const inner = { left: rect.left + left * sx, top: rect.top + top * sy, width: Math.max(0, rect.width - (left + right) * sx), height: Math.max(0, rect.height - (top + bottom) * sy) };
  return whole - overlap(inner, box);
}

/**
 * How much of `box`, in square pixels, one label paints of its own, apart from its pseudo-elements: the whole overlap of its
 * rectangle when it draws a box of its own (see `paintsOwnBox`), a faint background's alpha times that overlap, and its painted border
 * ring (see `borderInk`). A label under the opacity floor still counts, scaled by its opacity, so that many faint layers add up
 * instead of each rounding to nothing (#830, D491, Neon r5 P2-1).
 */
function paintedInk(node: Ancestor, css: StyleView, rect: Box, box: Edges, warped: () => boolean): number {
  const opacity = Number.parseFloat(css.opacity);
  const factor = Number.isFinite(opacity) && opacity < MIN_OPACITY ? Math.max(0, opacity) : 1;
  if (factor === 0) return 0;
  // A border image can fill and spread (its outset) over any area whatever the box and its border say, so it is checked before
  // the label's own box is: a label that paints its own box would otherwise return only the overlap of its rectangle (Neon r6 P1-2).
  if (isSet(css.borderImageSource)) return factor * (box.right - box.left) * (box.bottom - box.top);
  const own = paintsOwnBox(node, css);
  if (own === true) {
    // The label's rectangle, grown by how far its outline and shadow reach past it.
    const reach = reachOf(node, css, rect, warped);
    const grown = Number.isFinite(reach) ? { left: rect.left - reach, top: rect.top - reach, width: rect.width + 2 * reach, height: rect.height + 2 * reach } : undefined;
    return factor * (grown ? overlap(grown, box) : (box.right - box.left) * (box.bottom - box.top));
  }
  return factor * (own * overlap(rect, box) + borderInk(node, css, rect, box, warped));
}

/**
 * How far, in viewport pixels, a label's outline and outer box shadows may paint past its border box: 0 when it has neither, NaN
 * when this cannot tell (a shadow it cannot read, a label in warped space, or a size ratio it cannot compute), which reads as the
 * whole field. An outline reaches its width plus its offset (a negative offset only pulls it in); a shadow reaches its offset, its
 * blur and its spread (an `inset` shadow stays inside the box). The reach is one number for every side, the largest any side gets, so
 * it can only over-count. It is scaled by what the label's transforms do to it, the way a border's width is (see `borderInk`).
 */
function reachOf(node: Ancestor, css: StyleView, rect: Box, warped: () => boolean): number {
  let reach = 0;
  if (isSet(css.outlineStyle) && pixels(css.outlineWidth) !== 0) reach = pixels(css.outlineWidth) + Math.max(0, css.outlineOffset === undefined ? 0 : pixels(css.outlineOffset));
  if (isSet(css.boxShadow)) {
    for (const shadow of splitList(css.boxShadow!)) {
      // A shadow's colour is a word, a hex value or a function; its lengths are the only bare numbers left once those are taken out.
      const rest = shadow.replace(/[a-z-]+\((?:[^()]|\([^()]*\))*\)/gu, " ").split(/\s+/u).filter((token) => token !== "");
      if (rest.includes("inset")) continue;
      const lengths = rest.filter((token) => /^-?[\d.]+(?:px)?$/u.test(token)).map(Number.parseFloat);
      if (lengths.length < 2 || lengths.length > 4 || !lengths.every(Number.isFinite)) return Number.NaN;
      const [x = 0, y = 0, blur = 0, spread = 0] = lengths;
      reach = Math.max(reach, Math.max(Math.abs(x), Math.abs(y)) + blur + Math.max(0, spread));
    }
  }
  if (reach === 0) return 0;
  if (!Number.isFinite(reach) || warped()) return Number.NaN;
  const { offsetWidth, offsetHeight } = node;
  if (!(offsetWidth && offsetHeight && offsetWidth > 0 && offsetHeight > 0)) return Number.NaN;
  return reach * Math.max(rect.width / offsetWidth, rect.height / offsetHeight);
}

/**
 * Whether the element draws a box of its own, apart from its border ring and its pseudo-elements: `true` for a replaced or SVG
 * element or a form control, a background colour of alpha 0.1 or more (or one this cannot read), a background image, a backdrop
 * filter, a box shadow or an outline. Otherwise the alpha of a fainter background colour, which is how much of its rectangle it
 * paints (0 when it paints none).
 */
function paintsOwnBox(node: Ancestor, css: StyleView): true | number {
  if (node.namespaceURI === SVG_NAMESPACE || DRAWN_TAGS.has(localNameOf(node) ?? "")) return true;
  const background = colourAlpha(css.backgroundColor ?? "transparent");
  if (background === undefined || background >= MIN_OPACITY) return true;
  if (isSet(css.backgroundImage) || isSet(css.backdropFilter) || isSet(css.boxShadow) || (isSet(css.outlineStyle) && pixels(css.outlineWidth) !== 0)) return true;
  // `content` on the element itself replaces what it draws with an image (Chromium 158 paints it on a label, and not on an input).
  // Real labels never set it, so it counts the whole rectangle (Neon r6 P1-1).
  if (css.content !== undefined && ![ "", "none", "normal", '""', "''" ].includes(css.content)) return true;
  return background;
}

/**
 * How a probe point came out when the field is not the topmost element there and `top` is (#830, D491). Only a label the page
 * ties to the field can be part of it, and only while all such labels together paint little of it (see `LABEL_INK_SHARE`); its
 * text alone over the point is a soft hit (see `SOFT_POINTS`). Anything else the browser reports on top is a cover, whatever it
 * paints: the fill does not judge paint of other elements, and a cover that takes no pointer events never gets here (it is the
 * accepted residual in docs/design/secrets-fill-release.md).
 *
 * A label on top is not enough on its own. A transparent label that takes pointer events and lies over a field is the topmost
 * element at every point even when the field is not there to be clicked (clipped away by `clip-path` or by an `overflow: hidden`
 * parent) or when an opaque element of the page sits between the two. So on this path only, and never for a field that is itself
 * on top, the browser's whole stack at the point is asked, from the field's own root so that a shadow tree's elements are in it:
 * the field must be in the stack, and every element above it must be one of its labels and not a shadow host. Anything else is a
 * cover. Normal fields keep the cheap `elementFromPoint` answer and never get here.
 */
function coverOver(element: FieldElement, doc: PageDocument, top: unknown, x: number, y: number, openShadow: ShadowOpener, labels: LabelJudge | undefined): Verdict {
  if (!labels || !labels.has(top) || !labels.inkFits) return "cover";
  const home = element.getRootNode?.() as { elementsFromPoint?(x: number, y: number): unknown[] } | undefined;
  const stack = home?.elementsFromPoint ? home.elementsFromPoint(x, y) : doc.elementsFromPoint?.(x, y);
  const at = stack?.indexOf(element) ?? -1;
  if (!stack || at < 0) return "cover";
  let verdict: Verdict = "hit";
  for (let i = 0; i < at; i++) {
    const node = stack[i] as Ancestor;
    if (!labels.has(node) || (canHostShadow(elementName(node)) && openShadow(node))) return "cover";
    if (!labels.textFits && textAt(node, x, y)) verdict = "soft";
  }
  return verdict;
}

/** How far in from the top and bottom edge the edge-row probes are, in CSS pixels or a quarter of the field's height if less: a strength bar or focus underline of 4 to 5 px sits in the edge. */
const PROBE_EDGE = 6;

/**
 * The band at the right of a field that the probes leave alone: the larger of 64 px and 22% of its width. A "Show" button, a
 * clear button and a pair of icons sit there in real logins, and each is the topmost element over a field that is plainly in sight
 * (a field of 260 px has 196 px to its left). The right-hand probes stop at `1 - band / width`, and never left of 55% of the
 * field so that a narrow field is still probed across more than its middle. A cover that is only in this band leaves three
 * quarters of a wide field in plain sight and is not refused; one that reaches past it is (the probes cover the rest).
 */
const PROBE_BAND = 64;

/** The share of a field's width that is the band, when that is more than `PROBE_BAND` pixels (see `PROBE_BAND`). */
const PROBE_BAND_SHARE = 0.22;

/** 2^32, to turn a draw of `PROBE_DRAW` into a fraction in [0, 1). */
const UINT32 = 0x1_0000_0000;

/** The cell of the box (fractions of its width and height: left, right, top, bottom) the middle probe is drawn in. */
const CENTRE_CELL = [0.375, 0.625, 0.375, 0.625] as const;

/** The top-left corner of the cell each quadrant probe is drawn in; each cell is an eighth of the box each way. */
const QUADRANT_CELLS = [[0.1875, 0.1875], [0.6875, 0.1875], [0.1875, 0.6875], [0.6875, 0.6875]] as const;

/** The left edge of the cell each edge-row probe is drawn in, and whether the row is at the bottom (else the top). */
const EDGE_ROWS = [[0.25, false], [0.6, false], [0.25, true], [0.6, true]] as const;

/**
 * Whether the browser itself says the field is what a person would click: at nine points of its box (`box`, see `probeBox`) it
 * is the topmost element, or the topmost is one of its own labels within budget (see `coverOver`). The points are the middle, four
 * points in the inner quadrants (a quarter and three quarters across and down) and four points just inside the top and bottom
 * edges (inset `PROBE_EDGE`, or a quarter of the height); each is drawn at random inside a cell of an eighth of the box around that
 * place, so a cover cannot leave the pinholes where a fixed set of points would land. A cover of a third of the field misses all
 * nine points about 3 times in a hundred, and of a half about 2 in a thousand: two white rectangles that leave a 2 px slit, or
 * a `clip-path` cover with three pinholes, fail. The left edge is not probed, and nor is the right band (see `PROBE_BAND`): that is
 * where a lock icon, a show-password button and a clear button sit in a real login, and each of them is the topmost element there.
 * The top and bottom rows are 6 px in, clear of the 4 to 5 px strength bar or focus underline a field often has along its edge.
 * The labels the page ties to the field are part of it within a budget (see `LABEL_INK_SHARE`), and at most `SOFT_POINTS` points
 * may lie under a label's text alone (a floating label), and none under any other element.
 *
 * A cover with `pointer-events: none` is skipped by the browser's hit test and is invisible here; the paint checks (opacity,
 * masks) are all that is left against it. That is the accepted residual (see the header).
 */
function hitsField(element: FieldElement, doc: PageDocument, box: Edges, openShadow: ShadowOpener): boolean {
  const width = box.right - box.left, height = box.bottom - box.top;
  const inset = Math.min(PROBE_EDGE, height / 4);
  // The right-hand probes stay left of the band a button or an icon takes in a real login (see `PROBE_BAND`).
  const right = Math.max(0.55, 1 - Math.max(width * PROBE_BAND_SHARE, PROBE_BAND) / width);
  globalThis.crypto.getRandomValues(PROBE_DRAW);
  const view = doc.defaultView;
  // One reader for this call: each style is asked of the browser once however many points meet it, and nothing is kept after.
  const read = view?.getComputedStyle ? styleReader(view) : undefined;
  // The field's labels are measured by the first probe that meets one, and not at all when none does.
  const labels = read ? labelsOf(element, doc, box, read, openShadow) : undefined;
  let next = 0, soft = 0;
  /** One probe: a point in the cell [`x0`, `x1`] x [`y0`, `y1`] (fractions of the box), or on an edge row when `row` is given. */
  const probe = (x0: number, x1: number, y0: number, y1: number, row?: number): boolean => {
    const x = box.left + width * (x0 + (x1 - x0) * (PROBE_DRAW[next++]! / UINT32));
    const y = row ?? box.top + height * (y0 + (y1 - y0) * (PROBE_DRAW[next++]! / UINT32));
    const top = topAt(doc, x, y, openShadow);
    const verdict: Verdict = top === element ? "hit" : coverOver(element, doc, top, x, y, openShadow, labels);
    if (verdict === "soft") soft++;
    return verdict !== "cover" && soft <= SOFT_POINTS;
  };
  if (!probe(...CENTRE_CELL)) return false;
  for (const [x0, y0] of QUADRANT_CELLS) { const left = Math.min(x0, right - 0.125); if (!probe(left, left + 0.125, y0, y0 + 0.125)) return false; }
  for (const [x0, bottom] of EDGE_ROWS) { const left = Math.min(x0, right - 0.15); if (!probe(left, left + 0.15, 0, 0, bottom ? box.bottom - inset : box.top + inset)) return false; }
  return true;
}

/**
 * Whether the field is drawn visibly, judged from the paint properties the hit test cannot see: none of its ancestors is
 * `inert`, the opacity multiplied down the ancestors (with `filter: opacity()`) stays at or above `MIN_OPACITY`, the brightness
 * and contrast amounts of every filter multiplied together and the blurs added up stay inside the bounds (see `FilterTotals`),
 * and every mask over it lets the central band of `seen` through (see `maskLeastAlpha`). Geometry is not judged here: clips, overflow,
 * containing blocks and scroll reach are what the browser's hit test answers (see `hitsField`).
 *
 * A top-layer element (see `inTopLayer`) restarts the walk from the viewport: its own opacity and masks, and those of everything
 * below it, count, but nothing above it does except `inert` and CSS `zoom`, which multiplies down the box tree and not the
 * stacking one. A real login in a modal is therefore not refused for the faded wrapper the page put the dialog element in.
 * `inert` above a top-layer element is refused in every case, though Chromium 158 treats the two kinds differently
 * (`<div inert><dialog>` opened with `showModal()` stays interactive): a page that makes the whole tree around a dialog inert
 * is more likely hiding the field than showing a login, and refusing is the safe side.
 *
 * A mask clips its box (CSS Masking 1 §6) and does not change what a hit test answers, so it is a paint check here, with the
 * coordinate-space refusals it needs: a mask's stops are in the masked box's own coordinates and the field's rectangle is in
 * the viewport, so a transform, zoom, motion path, perspective or SVG `viewBox` at or above a mask refuses (see `warpsSpace`).
 */
function paints(element: FieldElement, box: Box, seen: Edges, openShadow: ShadowOpener): boolean {
  const view = element.ownerDocument?.defaultView;
  const style = view?.getComputedStyle ? (node: Ancestor) => view.getComputedStyle!(node as never) : undefined;
  let opacity = 1;
  // Every brightness, contrast and blur met on the way up, judged together at the end (see `FilterTotals`).
  const filters = noFilters();
  // Set once the walk passes a top-layer element: everything above it is outside what draws the field.
  let topLayer = false;
  // Set once the walk meets a mask: from there up to the top layer or the root every box must leave the coordinate space alone.
  let maskBelow = false;
  const maskedBoxes: { css: StyleView; own: Box }[] = [];
  for (let node: Ancestor | undefined = element; node; node = parentOf(node, openShadow)) {
    if (node.hasAttribute?.("inert")) return false;
    if (!style) continue;
    const css = style(node);
    if (topLayer) {
      if (maskBelow && isZoomed(css)) return false;
      continue;
    }
    // A blend mode other than `normal` can make a drawn box the colour of what is behind it (`screen` on white, `multiply` on
    // black), and no property says what is behind: every one refuses, from the field up to the top layer.
    if (isSet(css.mixBlendMode) && css.mixBlendMode !== "normal") return false;
    const through = filterFactor(css.filter, filters);
    if (through === undefined) return false;
    const alpha = Number.parseFloat(css.opacity);
    opacity *= (Number.isFinite(alpha) ? alpha : 1) * through;
    if (opacity < MIN_OPACITY) return false;
    // A field drawn with no glyphs (a computed `font-size` under 1 px) has nothing to show, and it is the one box whose own
    // text a page can erase without a property this walk reads. Only the field's own size counts: ancestors' text is not drawn by it.
    if (node === element && css.fontSize !== undefined && Number.parseFloat(css.fontSize) < 1) return false;
    const masked = hasMaskLayer(css.maskImage) || isSet(css.webkitMaskBoxImage) || isSet(css.webkitMaskBoxImageSource);
    if (masked) maskBelow = true;
    // A `viewBox` scales everything in an `<svg>` (and its `<foreignObject>`) without any CSS property (SVG 2 §8.2).
    if (maskBelow && (warpsSpace(css) || node.namespaceURI === SVG_NAMESPACE)) return false;
    if (masked) maskedBoxes.push({ css, own: node === element ? box : node.getBoundingClientRect() });
    if (inTopLayer(node, css)) topLayer = true;
  }
  if (!filtersLeaveItDrawn(filters)) return false;
  for (const { css, own } of maskedBoxes) {
    const through = maskLeastAlpha(css, own, seen);
    if (through === undefined) return false;
    opacity *= through;
    if (opacity < MIN_OPACITY) return false;
  }
  return true;
}

/** The cheap checks, which every candidate gets: connected, enabled, writable, and the browser's own visibility answer. */
function eligible(element: FieldElement): boolean {
  if (!element.isConnected || element.disabled || element.readOnly) return false;
  // `checkOpacity` is left off on purpose: it also fails a top-layer login (a modal dialog or popover) inside an `opacity: 0`
  // wrapper, which is drawn and hit (a top-layer element ignores its ancestors' opacity). `paints` multiplies opacity down
  // the ancestors itself, with that escape, and refuses anything under `MIN_OPACITY`, which includes exactly 0.
  // `checkVisibilityCSS` covers `visibility`, and `contentVisibilityAuto` a field in a `content-visibility: auto` section the
  // browser has skipped (no layout, so every box test below would read nothing).
  if (element.checkVisibility && !element.checkVisibility({ checkVisibilityCSS: true, contentVisibilityAuto: true })) return false;
  const box = element.getBoundingClientRect();
  return box.width >= MIN_BOX && box.height >= MIN_BOX;
}

/** The part of `box` inside a viewport of `width` by `height`. */
function visibleOf(box: Box, width: number, height: number): Edges {
  return { left: Math.max(0, box.left), top: Math.max(0, box.top), right: Math.min(width, box.left + box.width), bottom: Math.min(height, box.top + box.height) };
}

/** Whether a rectangle is at least `MIN_BOX` each way. */
const roomy = (edges: Edges): boolean => edges.right - edges.left >= MIN_BOX && edges.bottom - edges.top >= MIN_BOX;

/**
 * Whether a box sits where a person would use it, on one axis: a field that fits in the viewport must have its middle in view
 * and at least half of its length showing; a field longer than the viewport must have at least half the viewport's length of
 * it showing (the rest can only be reached by scrolling inside it). A sliver at the edge is not a field a person sees: a hostile page
 * parks a field there so that a hit test of the visible bit passes (#830, D491).
 */
function axisInPlace(start: number, length: number, view: number): boolean {
  const shown = Math.min(view, start + length) - Math.max(0, start);
  if (length > view) return shown >= view / 2;
  const middle = start + length / 2;
  return middle >= 0 && middle < view && shown >= length / 2;
}

/** Whether a box is in place on both axes (see `axisInPlace`) and big enough to use. */
const inPlace = (box: Box, width: number, height: number): boolean =>
  roomy(visibleOf(box, width, height)) && axisInPlace(box.left, box.width, width) && axisInPlace(box.top, box.height, height);

/**
 * The part of a field the hit test probes: its whole box, clamped to the viewport only on an axis where the box is longer than
 * the viewport (the rest of such a field cannot be on screen at once). A field that fits is probed edge to edge, so one that
 * runs off the viewport fails: the browser answers nothing outside it.
 */
function probeBox(box: Box, width: number, height: number): Edges {
  const clamp = (start: number, length: number, view: number): [number, number] =>
    length > view ? [Math.max(0, start), Math.min(view, start + length)] : [start, start + length];
  const [left, right] = clamp(box.left, box.width, width), [top, bottom] = clamp(box.top, box.height, height);
  return { left, top, right, bottom };
}

/** What the expensive checks found: `yes` (seen), `no` (not, whatever the page is scrolled to) or `far` (not placed or not clear without a scroll). */
type Proof = "yes" | "no" | "far";

/**
 * Remembers where a scan started scrolling from, so that one scroll back at the end of the whole scan puts the page where it was
 * (#830, D491). Each scroll fires `scroll` and `scrollend` events at the page, asynchronously even after a synchronous restore, so
 * a scan scrolls only when it has to and restores once, instead of once per field.
 */
interface ScrollKeeper {
  origin?: { readonly view: NonNullable<PageDocument["defaultView"]>; readonly left: number; readonly top: number };
}

/**
 * The expensive checks, for a field that passed `eligible` and that the fill might write. The field must be in place (see
 * `inPlace`), and with `scroll: "allowed"` the page is scrolled to it, the way a person scrolls, when it is not. Then its paint
 * (`paints`) and its hit test (`hitsField`) are asked. A field that is in place but fails them gets one scroll that centres it and
 * the same two checks again: a sticky header over it is cleared by a scroll, and a person would scroll too. The browser decides the
 * rest, so nothing of overflow, `clip-path`, `clip`, containing blocks, the top layer's escape, writing mode or scroll reach is
 * modelled here. With `scroll: "never"` nothing is scrolled: a field that is not placed, or fails its hit test, is `far`, which the
 * scan answers later, with a scroll, only if no field in view can take its place. A scan notes where it started in `keeper` and
 * puts the scroll position back once at its end; a write leaves the page where it moved it. Without a window, a viewport or
 * `elementFromPoint` the browser cannot be asked and the field is refused.
 */
function placedAndSeen(element: FieldElement, openShadow: ShadowOpener, scroll: "allowed" | "never", keeper?: ScrollKeeper): Proof {
  const doc = element.ownerDocument, view = doc?.defaultView;
  if (!doc || !view || !doc.elementFromPoint) return "no";
  const size = () => ({ width: doc.scrollingElement?.clientWidth ?? view.innerWidth ?? 0, height: doc.scrollingElement?.clientHeight ?? view.innerHeight ?? 0 });
  let box = element.getBoundingClientRect(), { width, height } = size();
  let scrolled = false;
  const centre = (): void => {
    if (keeper && !keeper.origin) keeper.origin = { view, left: view.scrollX, top: view.scrollY };
    scrolled = true;
    scrollLikeAPerson(doc, view, box, width, height);
    box = element.getBoundingClientRect();
    ({ width, height } = size());
  };
  const paintsNow = (): boolean => paints(element, box, visibleOf(box, width, height), openShadow);
  const hitNow = (): boolean => hitsField(element, doc, probeBox(box, width, height), openShadow);
  if (scroll === "never") return !inPlace(box, width, height) ? "far" : !paintsNow() ? "no" : hitNow() ? "yes" : "far";
  for (let pass = 0; pass < 2 && !inPlace(box, width, height); pass++) centre();
  const seen = (): boolean => inPlace(box, width, height) && paintsNow() && hitNow();
  if (seen()) return "yes";
  if (scrolled) return "no";
  centre();
  return seen() ? "yes" : "no";
}

/**
 * Scrolls the viewport so that the centre of `box` is in the middle of it, on the axes a person can scroll. Programmatic
 * scrolling ignores `overflow: hidden` and `clip` on the viewport, while a wheel or the keyboard cannot move such an axis, so a
 * field placed beyond a locked axis (a common way to hide a trap, and what `body { overflow-x: hidden }` does for off-screen
 * menus) would be brought into view by a script and never by a person. This is the one piece of scroll reach the hit test cannot
 * answer, and it is read from the viewport's own overflow only: `html`'s (CSS Overflow 3 §3.3), or `body`'s when `html`'s is
 * `visible` on both axes and neither has layout or paint containment (CSS Containment 2 §2 stops the propagation). Only the viewport is scrolled, never an inner scroller (`scrollIntoView` would also scroll those, and
 * reveal fields in a box a person cannot scroll): a field inside a scrolled-out part of a scroll box stays hidden and is refused.
 */
function scrollLikeAPerson(doc: PageDocument, view: NonNullable<PageDocument["defaultView"]>, box: Box, width: number, height: number): void {
  if (!view.scrollBy || !view.getComputedStyle || !doc.documentElement) return;
  const root = view.getComputedStyle(doc.documentElement as never), body = doc.body ? view.getComputedStyle(doc.body as never) : root;
  // CSS Overflow 3 §3.3 takes `body`'s overflow for the viewport when `html`'s is `visible`, and CSS Containment 2 §2 stops that
  // propagation when either has layout or paint containment (`content` and `strict` include both): body's overflow then stays on
  // body, and the viewport is not locked by it. `html`'s own overflow is applied to the viewport whatever its containment.
  const stops = (css: StyleView): boolean => /\b(?:layout|paint|content|strict)\b/u.test(css.contain ?? "");
  const viewport = root.overflowX === "visible" && root.overflowY === "visible" && !stops(root) && !stops(body) ? body : root;
  const locked = (value: string | undefined) => value === "hidden" || value === "clip";
  view.scrollBy({
    left: locked(viewport.overflowX) ? 0 : box.left + box.width / 2 - width / 2,
    top: locked(viewport.overflowY) ? 0 : box.top + box.height / 2 - height / 2,
    behavior: "instant",
  });
}

/** True when the person can see and type into the field now: `eligible`, then `placedAndSeen`, scrolling as a person would. A write leaves the page where the scroll put it. */
function usable(element: FieldElement, openShadow: ShadowOpener): boolean {
  return eligible(element) && placedAndSeen(element, openShadow, "allowed") === "yes";
}

/** The inferred role of one field before it is placed in a form. `text` is a plain text field that may be a user name. */
type Role = FieldKind | "text" | "digit" | undefined;

/** Classifies one usable field from its attributes alone. */
export function fieldRole(element: FieldElement): Role {
  const type = element.type.toLowerCase();
  if (!TEXT_TYPES.has(type)) return undefined;
  const tokens = autocompleteTokens(element);
  if (tokens.includes("new-password")) return undefined;
  if (tokens.includes("one-time-code")) return element.maxLength === 1 ? "digit" : "otp";
  if (tokens.includes("current-password")) return "password";
  if (type === "password") return "password";
  if (tokens.includes("username") || tokens.includes("email")) return "username";
  const hints = hintWords(element);
  if (type !== "email" && OTP_HINT.test(hints) && !NOT_OTP_HINT.test(hints)) return element.maxLength === 1 ? "digit" : "otp";
  if (element.maxLength === 1 && (type === "tel" || type === "number" || element.getAttribute("inputmode") === "numeric")) return "digit";
  // "Email address" is the most common label a login name has, so on an email field the word "address" does not rule it out.
  // Every other ruling-out word still does: a search box for email addresses is not a login.
  const email = type === "email" || EMAIL_HINT.test(hints);
  if (NOT_USER_HINT.test(email ? hints.replace(/address/gu, "") : hints)) return undefined;
  if (email || USER_HINT.test(hints)) return "username";
  return type === "text" || type === "" || type === "tel" ? "text" : undefined;
}

/** The deepest focused element, following focus into shadow roots (closed ones through `openShadow`). */
function deepActive(root: { readonly activeElement?: unknown }, openShadow: ShadowOpener): unknown {
  // The opener is a call into the extension's API, so it is asked only about an element that could hold a root (an `input` that
  // has focus cannot): the answer for the focused field is the common one, and it costs nothing.
  const open = (element: unknown): SearchRoot | null | undefined =>
    canHostShadow(elementName(element as Ancestor)) ? openShadow(element) : undefined;
  let active = root.activeElement;
  for (let shadow = active ? open(active) : undefined; shadow?.activeElement; shadow = open(shadow.activeElement)) {
    active = shadow.activeElement;
  }
  return active;
}

/**
 * The default way into shadow roots: the open root (the page's own `shadowRoot`), else a closed one through what the browser gives
 * an extension. Chromium has `chrome.dom.openOrClosedShadowRoot(element)`; Firefox (140 and later, the build the extension ships
 * for) puts `openOrClosedShadowRoot` on the element itself, in a content script's view of the page. Each is asked only of an
 * element that could host a root (it has `attachShadow`), and a throw from either means no root.
 *
 * Which of the two exists is decided once, here, not once per element: on Chromium the element property is a failed prototype
 * lookup, and a scan of a large page asks thousands of elements (#830, D491). `chrome.dom` is tried first when there is one and
 * the element's property is then never read; without it the property is the only way in.
 */
export function defaultShadowOpener(): ShadowOpener {
  const dom = (globalThis as { chrome?: { dom?: { openOrClosedShadowRoot?(element: unknown): SearchRoot | null } } }).chrome?.dom;
  const viaDom = dom?.openOrClosedShadowRoot ? (element: unknown) => dom.openOrClosedShadowRoot!(element) : undefined;
  return (element) => {
    const host = element as { shadowRoot?: SearchRoot | null; attachShadow?: unknown; openOrClosedShadowRoot?: SearchRoot | null };
    if (host.shadowRoot) return host.shadowRoot;
    if (!host.attachShadow) return undefined;
    try { return (viaDom ? viaDom(element) : host.openOrClosedShadowRoot) || undefined; } catch { return undefined; }
  };
}

/**
 * Finds every login form on the page, best first: the one holding the focused field, then one with a password, then a
 * user name step (the password comes on the next page), then a one-time code step.
 *
 * A form is the `<form>` its fields belong to; fields with no form (common in single-page apps) are grouped by the
 * document or shadow root they sit in.
 */
export function findForms(root: SearchRoot, openShadow: ShadowOpener = defaultShadowOpener(), options: { readonly restoreScroll?: boolean } = {}): FoundForm[] {
  const keeper: ScrollKeeper = {};
  try { return scanForms(root, openShadow, keeper); }
  finally {
    // One scroll back for the whole scan, and none when the scan did not scroll. The fill's own scan skips it: its writes scroll
    // to the same fields next, and a restore in between fires a second pair of scroll events at the page for nothing.
    if (options.restoreScroll !== false && keeper.origin) keeper.origin.view.scrollTo?.({ left: keeper.origin.left, top: keeper.origin.top, behavior: "instant" });
  }
}

/** The scan itself, noting in `keeper` where the page was scrolled from; see `findForms`. */
function scanForms(root: SearchRoot, openShadow: ShadowOpener, keeper: ScrollKeeper): FoundForm[] {
  // The scan asks the opener about every element once; only the visibility walk asks about ancestors again and again.
  const ancestors = memoOpener(openShadow);
  const active = deepActive(root, openShadow);
  const groups = new Map<object, { element: FieldElement; role: Role }[]>();
  // Walks every root once, in document order, and sets aside the fields that could be part of a login. The visibility checks
  // run after the walk and only for what the fill could write (see `resolveInView`).
  const candidates: { element: FieldElement; role: Role; scope: SearchRoot }[] = [];
  const walk = (scope: SearchRoot): void => {
    for (const node of Array.from(scope.querySelectorAll("*"))) {
      // The name alone settles most elements; the namespace is read only for the few it could matter for (see `elementName`).
      const tag = localNameOf(node as Ancestor);
      if (tag === "input" && isHtmlNode(node as Ancestor)) {
        const element = node as FieldElement;
        // The role reads only attributes; the cheap checks read the box and the browser's visibility answer, so they run
        // only for fields that could be part of a login.
        const role = fieldRole(element);
        if (role) candidates.push({ element, role, scope });
      }
      const shadow = canHostShadow(tag) && isHtmlNode(node as Ancestor) ? openShadow(node) : undefined;
      if (shadow) walk(shadow);
    }
  };
  walk(root);
  for (const { element, role, scope } of candidates) {
    if (!eligible(element)) continue;
    const key = element.form ?? scope;
    const list = groups.get(key) ?? [];
    list.push({ element, role });
    groups.set(key, list);
  }
  // The expensive checks (scroll, paint, hit test) run once per field, and only for the fields a form would pick.
  const proven = new Map<FieldElement, Proof>();
  const prove = (element: FieldElement, scroll: "allowed" | "never"): Proof => {
    let proof = proven.get(element);
    if (proof === undefined || (proof === "far" && scroll === "allowed")) proven.set(element, proof = placedAndSeen(element, ancestors, scroll, keeper));
    return proof;
  };

  // Every group is read from the fields in view first (see `resolveInView`). A group that is left incomplete by fields that need a
  // scroll is read again with scrolling only when that can matter: it already has a form in view to complete, or what its
  // fields could make is better than any form found in view, so a far honeypot never makes the scan scroll while a login is on screen.
  const rankOf = (form: FoundForm): number => (form.focused ? 0 : form.password ? 1 : form.username ? 2 : 3);
  const first = [...groups.values()].map((fields) => ({ fields, ...resolveInView(fields, active, prove) }));
  const best = Math.min(Number.POSITIVE_INFINITY, ...first.flatMap((entry) => (entry.form ? [rankOf(entry.form)] : [])));
  const forms: { form: FoundForm; rank: number }[] = [];
  for (const { fields, form: inView, incomplete } of first) {
    const potential = incomplete && !inView ? formFrom(fields, active) : undefined;
    const form = incomplete && (inView || (potential && rankOf(potential) < best)) ? resolveScrolling(fields, active, prove) : inView;
    if (form) forms.push({ form, rank: rankOf(form) });
  }
  return forms.sort((a, b) => a.rank - b.rank).map((entry) => entry.form);
}

/** Which kind of field a role fills: a plain text field may be a user name, a digit box is part of a code. */
function kindOf(role: Role): FieldKind | undefined {
  return role === "text" || role === "username" ? "username" : role === "digit" || role === "otp" ? "otp" : role;
}

/** The fields a form picked: the user name, the password and the code boxes, at most a handful. */
function picksOf(form: FoundForm): FieldElement[] {
  return [form.username, form.password, ...(form.otp ?? [])].filter((element): element is FieldElement => !!element);
}

/**
 * Builds the form a group would fill from the fields that can be proven in view, without scrolling (`prove(.., "never")`), and
 * says whether fields that need a scroll would have added a kind of field the form lacks (`incomplete`). The expensive checks run
 * only on the fields the form picks: the user name, the password and the code boxes, at most a handful. A picked field that fails
 * is dropped and the group is read again, so a hidden honeypot before the real user name makes the real one the pick, as it did
 * when every field was proven up front.
 *
 * Why not scroll at once (#830, D491): a scan that scrolled to every candidate would fire scroll events at the page for a honeypot
 * parked far off screen while an in-view login sat in plain sight, and the page would learn that the pop-up opened before any
 * pick. The one case the page can still see is a form that is only reachable by scrolling (see `resolveScrolling`).
 */
function resolveInView(fields: { element: FieldElement; role: Role }[], active: unknown, prove: (element: FieldElement, scroll: "allowed" | "never") => Proof): { form?: FoundForm; incomplete: boolean } {
  let rest = fields, form: FoundForm | undefined;
  const far = new Set<FieldElement>();
  for (;;) {
    form = formFrom(rest, active);
    if (!form) break;
    const unproven = picksOf(form).filter((element) => { const proof = prove(element, "never"); if (proof === "far") far.add(element); return proof !== "yes"; });
    if (unproven.length === 0) break;
    rest = rest.filter((field) => !unproven.includes(field.element));
  }
  const have = new Set(form ? picksOf(form).map((element) => kindOf(fields.find((field) => field.element === element)!.role)) : []);
  const incomplete = fields.some((field) => far.has(field.element) && !have.has(kindOf(field.role)));
  return form ? { form, incomplete } : { incomplete };
}

/**
 * Builds the form a group would fill with scrolling allowed, as the first design did: each picked field is scrolled to the way a
 * person would, and one that fails is dropped and the group read again. Used only for a group `resolveInView` left incomplete,
 * and only when that can matter (see `scanForms`): the only login is below the fold, or half of it is.
 */
function resolveScrolling(fields: { element: FieldElement; role: Role }[], active: unknown, prove: (element: FieldElement, scroll: "allowed" | "never") => Proof): FoundForm | undefined {
  let rest = fields;
  for (;;) {
    const form = formFrom(rest, active);
    if (!form) return undefined;
    const bad = picksOf(form).filter((element) => prove(element, "allowed") !== "yes");
    if (bad.length === 0) return form;
    rest = rest.filter((field) => !bad.includes(field.element));
  }
}

/** Builds one form from its classified fields in document order, or undefined when nothing in it is fillable. */
function formFrom(fields: { element: FieldElement; role: Role }[], active: unknown): FoundForm | undefined {
  const passwordAt = fields.findIndex((field) => field.role === "password");
  const password = passwordAt >= 0 ? fields[passwordAt]!.element : undefined;
  // The user name: a field that says so, else the nearest plain text field before the password.
  let username = fields.find((field) => field.role === "username")?.element;
  if (!username && passwordAt > 0) {
    for (let i = passwordAt - 1; i >= 0; i--) {
      if (fields[i]!.role === "text") { username = fields[i]!.element; break; }
    }
  }
  // A one-time code: one field, or a run of at least four one-character boxes.
  let otp: FieldElement[] | undefined;
  const single = fields.find((field) => field.role === "otp");
  if (single) otp = [single.element];
  else {
    let run: FieldElement[] = [];
    for (const field of fields) {
      if (field.role === "digit") run.push(field.element);
      else if (run.length >= 4) break;
      else run = [];
    }
    if (run.length >= 4) otp = run;
  }
  if (!password && !username && !otp) return undefined;
  const focused = active !== undefined && fields.some((field) => field.element === active);
  return {
    ...(username ? { username } : {}),
    ...(password ? { password } : {}),
    ...(otp ? { otp } : {}),
    focused,
  };
}

/** What a scan tells the extension: the kinds of field in the best form, or none. */
export function summarise(form: FoundForm | undefined): FormSummary {
  if (!form) return { fields: [] };
  const fields: FieldKind[] = [];
  if (form.username) fields.push("username");
  if (form.password) fields.push("password");
  if (form.otp) fields.push("otp");
  return { fields };
}

/**
 * Writes `value` into one field the way typing would reach the page's code: through the `value` setter of the element's
 * class (so a framework that wraps the instance's own property still sees the change), then `input` and `change` events
 * that bubble out of shadow roots. The value is never read back.
 *
 * `stillOk` is the caller's eligibility check (visible, enabled, writable, same kind). It runs once more after `focus()`
 * and immediately before the setter, because `focus()` fires `blur` and `focusout` on the previous field and `focus` and
 * `focusin` on this one, all into the page's own code (UI Events, focus event order). A listener there can hide, detach,
 * disable, retype or inert the field, or wrap it in a closed shadow root with a clip, after any check the caller made
 * before the call. Nothing runs between this check and the setter, so a field that fails it is not written: the call
 * returns `false`, and the caller reports the field skipped. The `input` and `change` events come after the write and carry
 * no value of their own, so no further check can protect a value that is already in the field.
 */
export function writeValue(element: FieldElement, value: string, stillOk: () => boolean): boolean {
  let proto: object | null = Object.getPrototypeOf(element);
  let setter: ((this: unknown, value: string) => void) | undefined;
  while (proto && !setter) {
    setter = Object.getOwnPropertyDescriptor(proto, "value")?.set;
    proto = Object.getPrototypeOf(proto);
  }
  if (!setter) throw new Error("This field cannot be filled");
  // The page is not scrolled by `focus()`: `stillOk` scrolls the way a person would, and refuses when that does not bring the field into view.
  element.focus?.({ preventScroll: true });
  if (!stillOk()) return false;
  setter.call(element, value);
  element.dispatchEvent(new Event("input", { bubbles: true, composed: true }));
  element.dispatchEvent(new Event("change", { bubbles: true }));
  return true;
}

/** Which kinds were filled, and which the item had but the form no longer offered. */
export interface FillOutcome {
  readonly filled: readonly FieldKind[];
  readonly skipped: readonly FieldKind[];
}

/** How `fillPage` reaches the page: the shadow-root opener and the document's current origin. Tests pass fakes. */
export interface FillPageOptions {
  readonly openShadow?: ShadowOpener;
  /** The origin of the document being filled now; defaults to `location.origin`. */
  readonly here?: () => string | undefined;
}

/**
 * Fills the released values into the page's best form as it is now, but only while the document's origin is still
 * `origin`, the one the values were released for. The check runs here, in the page, at the moment of writing: the
 * extension's own checks happen before an await, and the page can navigate during it. On another origin nothing is
 * written and every value is reported skipped.
 *
 * The form is found again here, not reused from the scan, so a re-rendered page is filled where its fields are now, and
 * only fields that still have the same kind are written. A one-time code is written one character per box when the form
 * splits it.
 */
export function fillPage(root: SearchRoot, values: FillValues, origin: string, options: FillPageOptions = {}): FillOutcome {
  const here = options.here ?? (() => (globalThis as { location?: { origin?: string } }).location?.origin);
  const filled: FieldKind[] = [];
  const skipped: FieldKind[] = [];
  if (here() !== origin) {
    for (const kind of ["username", "password", "otp"] as const) if (values[kind]) skipped.push(kind);
    return { filled, skipped };
  }
  const openShadow = options.openShadow ?? defaultShadowOpener();
  const form = findForms(root, openShadow, { restoreScroll: false })[0];
  // `usable` asks `openShadow` directly, so each check walks the ancestors as they are now. `writeValue` fires `focus`,
  // `input` and `change` into the page's own code, which may attach a shadow root (closed, with a faded wrapper around its slot)
  // over a field that passed the last check; any answer kept from before the write would miss it. The only state kept
  // across a write is the list of element references from `findForms`, and each is re-checked before its own write.
  // Modals are not re-walked: the focus gate (see `focused`) asks the browser, which knows what blocks a field.
  const fill = (kind: FieldKind, value: string | undefined, run: () => boolean) => {
    if (value === undefined || value === "") return;
    (run() ? filled : skipped).push(kind);
  };
  // The focus gate (#830, D491; HTML §6.6.3 and §4.11.4): an element that is inert, or blocked by an open modal dialog, cannot
  // take focus, so after `focus()` the browser's own answer, the document's active element followed down through every shadow
  // root, is the field only if a person could type into it. That one question replaces re-walking the page for dialogs after
  // every event, which cost 15 page walks per fill. It also fails closed for a page whose focus listener moves focus away (or
  // blurs): such a field is skipped, and `docs/design/secrets-fill-release.md` says so.
  const focused = (element: FieldElement): boolean => {
    const doc = element.ownerDocument;
    return !!doc && deepActive(doc, openShadow) === element;
  };
  // One check per write, after `focus()` and right before the setter: nothing can run between it and the value, and everything
  // that ran before it (the earlier writes' handlers, this field's focus handlers) is behind it. A pre-check before `focus()`
  // would only repeat it, and each is a hit test: after a write the browser must bring layout and paint up to date to answer
  // one, about 9 ms on a 10,000-element page (1 ms when nothing changed), so a second check per write doubled the fill time.
  const write = (element: FieldElement | undefined, value: string, role: (element: FieldElement) => boolean): boolean =>
    !!element && writeValue(element, value, () => focused(element) && role(element) && usable(element, openShadow));
  const is = (...roles: Role[]) => (element: FieldElement) => roles.includes(fieldRole(element));
  // A plain text field chosen because it sits before the password keeps the role "text".
  const isUsername = is("username", "text"), isPassword = is("password"), isOtp = is("otp"), isDigit = is("digit");
  fill("username", values.username, () => write(form?.username, values.username!, isUsername));
  fill("password", values.password, () => write(form?.password, values.password!, isPassword));
  // The user name and password writes ran the page's own input handlers, which may have changed the code field, and each box's
  // handler may change the next box. So every box is checked right before its own write; a check that fails stops the code
  // there and reports it skipped, even if earlier boxes already have their digits (a half-written code is the cost of not
  // checking all the boxes up front, which was six more hit tests).
  fill("otp", values.otp, () => {
    const boxes = form?.otp;
    if (!boxes?.length) return false;
    const code = values.otp!;
    if (boxes.length === 1) return write(boxes[0], code, isOtp);
    const chars = [...code];
    if (chars.length !== boxes.length) return false;
    for (const [i, box] of boxes.entries()) if (!write(box, chars[i]!, isDigit)) return false;
    return true;
  });
  return { filled, skipped };
}
