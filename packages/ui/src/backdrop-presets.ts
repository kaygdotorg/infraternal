// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shader background presets of Settings -> Themes -> Backgrounds (#691, J1636), as plain data and plain arithmetic.
 *
 * Two families live here:
 *
 * - The two OKLab backgrounds of `shader-backdrop.ts` (`mesh` and `silk`), drawn once as a still.
 * - The Paper presets: shaders from the Apache-2.0 package `@paper-design/shaders` (https://shaders.paper.design), tinted from
 *   the theme's palette. They are drawn by `apps/tracer/src/canvas/themes/paper-shaders.on-demand.ts`; this file holds nothing
 *   of the package, so the critical path (`backgrounds.ts` reads the ids) never pays for it.
 *
 * Every preset has an id (the saved value and the deep link `#/settings/themes?bg=<id>`), a name (the picker's tooltip and
 * VoiceOver label) and a one-line note. A Paper preset also has a CSS fallback for browsers without WebGL2 and for the first
 * frame before the shader is ready.
 *
 * Contrast (D365): a Paper preset only mixes the colours of {@link paperColours}, and the theme's own Grain slider is the only
 * grain, so the page behind a window stays inside {@link paperBackdropBounds}. The browser check renders every preset and
 * compares its darkest and lightest pixel with those bounds.
 */
import { hexToOklab, oklabToHex } from "./color";
import { hexToRgb, type BackdropRange, type Rgb } from "./glass-contrast";
import { modernPaletteOklab, type OklabTriple } from "./backdrop-colours";
import type { Theme } from "./themes";

/** One preset of the background picker. */
export interface BackdropPreset {
  /** The saved id, also the value of `?bg=` in a deep link. */
  id: string;
  /** The name a tooltip and a screen reader say. */
  name: string;
  /** What it looks like, in one short line. */
  note: string;
}

/** The two OKLab presets that need no third-party code. */
export const OKLAB_PRESETS: readonly BackdropPreset[] = [
  { id: "mesh", name: "Mesh", note: "Four glows around a calm centre" },
  { id: "silk", name: "Silk", note: "Wavy diagonal ribbons" },
];

/** The Paper presets, in the order the picker shows them. */
export const PAPER_PRESETS: readonly BackdropPreset[] = [
  { id: "marble", name: "Marble", note: "Slow marbled folds of colour" },
  { id: "whirl", name: "Whirl", note: "Bands of colour twisting around a point" },
  { id: "dust", name: "Dust", note: "A grainy wave of colour" },
  { id: "lava", name: "Lava", note: "Large soft blobs that merge and part" },
  { id: "ribbon", name: "Ribbon", note: "Smooth curved bands" },
  { id: "smoke", name: "Smoke", note: "A ring of drifting smoke" },
  { id: "halo", name: "Halo", note: "One soft glow off the centre" },
];

/** The id of a Paper preset. */
export type PaperId = "marble" | "whirl" | "dust" | "lava" | "ribbon" | "smoke" | "halo";

/** Every preset that draws the page with a shader, OKLab ones first. */
export const SHADER_PRESETS: readonly BackdropPreset[] = [...OKLAB_PRESETS, ...PAPER_PRESETS];

/** Reports whether `id` names a Paper preset. */
export const isPaperPreset = (id: string): id is PaperId => PAPER_PRESETS.some((preset) => preset.id === id);

/** The colours a Paper preset mixes: a deep colour for the back and four theme-hue colours, as `#rrggbb`. */
export interface PaperColours { back: string; colors: readonly [string, string, string, string] }

/** The OKLab palette of the OKLab presets, as hex: dark themes stay deep (L <= 0.44), light themes stay pale (L >= 0.90). */
export function paperColours(theme: Theme): PaperColours {
  const { deepBase, derived } = modernPaletteOklab(theme);
  const hex = (lab: OklabTriple): string => oklabToHex([lab[0], lab[1], lab[2]]);
  return { back: hex(deepBase), colors: [hex(derived[0]), hex(derived[1]), hex(derived[2]), hex(derived[3])] };
}

/** Eight-bit rounding and the browser's own colour handling may move a pixel by this much past the palette. */
const BOUNDS_SLACK = 3;

/**
 * The darkest and lightest colour a Paper preset can show behind a window, channel by channel: the palette, the theme's own
 * background (a window's tint sits over it) and a small slack for eight-bit rounding. `solveGlass` reads this range.
 */
export function paperBackdropBounds(theme: Theme): BackdropRange {
  const { back, colors } = paperColours(theme);
  const all: Rgb[] = [theme.bg, back, ...colors].map(hexToRgb);
  const lowest = (channel: 0 | 1 | 2): number => Math.max(0, Math.min(...all.map((c) => c[channel])) - BOUNDS_SLACK);
  const highest = (channel: 0 | 1 | 2): number => Math.min(255, Math.max(...all.map((c) => c[channel])) + BOUNDS_SLACK);
  return { dark: [lowest(0), lowest(1), lowest(2)], light: [highest(0), highest(1), highest(2)] };
}

/** Where each Paper preset's glows sit in its fallback (percent of the width and height) and how wide they are. */
const FALLBACK_LAYOUT: Record<PaperId, { at: ReadonlyArray<readonly [number, number]>; radius: number }> = {
  marble: { at: [[20, 25], [78, 18], [62, 80], [14, 78]], radius: 62 },
  whirl: { at: [[50, 12], [88, 52], [50, 90], [12, 52]], radius: 58 },
  dust: { at: [[30, 20], [80, 30], [70, 85], [18, 70]], radius: 55 },
  lava: { at: [[25, 70], [70, 25], [55, 60], [85, 85]], radius: 45 },
  ribbon: { at: [[5, 90], [35, 60], [65, 35], [95, 8]], radius: 50 },
  smoke: { at: [[50, 18], [82, 50], [50, 82], [18, 50]], radius: 40 },
  halo: { at: [[62, 38], [30, 70], [80, 78], [20, 22]], radius: 75 },
};

/** Formats a hex colour at an opacity as an `oklch()` string for a gradient stop. */
function oklchOf(hex: string, alpha = 1): string {
  const [L, a, b] = hexToOklab(hex);
  const chroma = Math.hypot(a, b);
  const hue = ((Math.atan2(b, a) * 180) / Math.PI + 360) % 360;
  return `oklch(${L.toFixed(4)} ${chroma.toFixed(4)} ${hue.toFixed(1)} / ${alpha})`;
}

/**
 * A plain CSS picture of a Paper preset: four soft glows over the deep colour, placed per preset. It is what a browser without
 * WebGL2 keeps, what the picker's tile shows for the first frame, and what the page shows until the shader has drawn once.
 */
export function cssPaperBackdrop(theme: Theme, id: PaperId): string {
  const { back, colors } = paperColours(theme);
  const { at, radius } = FALLBACK_LAYOUT[id];
  const glows = colors.map((colour, i) => {
    const [x, y] = at[i]!;
    return `radial-gradient(${radius}% ${radius}% at ${x}% ${y}% in oklch, ${oklchOf(colour, 0.92)} 0%, ${oklchOf(colour, 0.35)} 50%, ${oklchOf(colour, 0)} 100%)`;
  });
  return [...glows, `linear-gradient(${oklchOf(back)}, ${oklchOf(back)})`].join(", ");
}
