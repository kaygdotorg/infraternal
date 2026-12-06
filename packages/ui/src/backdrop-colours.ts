// SPDX-License-Identifier: AGPL-3.0-only
/** Computes Mesh and Silk colours and bounds without loading the WebGL renderer. */
import { hexToOklab, oklabToHex } from "./color";
import { hexToRgb, type BackdropRange, type Rgb } from "./glass-rules.on-demand";
import type { Theme } from "./themes";

/** The two shader-backed background families offered in Settings -> Appearance. */
export type ShaderBackgroundKind = "mesh" | "silk";


/** The ribbon warp of Silk: amplitude and spatial frequency of the two sine terms, and their phases. Shared by the evaluator and the GLSL. */
export const SILK_WARP = { a1: 0.11, f1: 1.0, p1: 1.3, a2: 0.045, f2: 2.3, p2: 0.4 } as const;


/** OKLab triple `[L, a, b]`. */
export type OklabTriple = readonly [number, number, number];

/** The derived OKLab palette for a theme: a deep base plus four theme-hue anchor stops. */
export interface ShaderPalette {
  deepBase: OklabTriple;
  derived: readonly [OklabTriple, OklabTriple, OklabTriple, OklabTriple];
}

/**
 * Derives a perceptual OKLab palette from `theme`.
 * Dark themes stay rich and low-luminance (`L <= 0.41`). Light themes are raised to `L >= 0.90` (J1574 Q3)
 * so all four text roles (`fg`, `fg2`, `accent`, `ok`) stay readable over translucent glass without solidifying cards.
 */
export function modernPaletteOklab(theme: Theme): ShaderPalette {
  const [bgL, bgA, bgB] = hexToOklab(theme.bg);
  const picks = [theme.accent, theme.ansi[6], theme.ansi[5], theme.ansi[4]];
  const targetL = theme.dark ? Math.min(0.41, bgL + 0.17) : Math.max(0.90, Math.min(0.94, bgL - 0.03));
  const chroma = theme.dark ? 0.13 : 0.068;
  const derived = picks.map((hex, index): OklabTriple => {
    const [, a, b] = hexToOklab(hex);
    const c = Math.hypot(a, b) || 1;
    const scaled = chroma * (index === 0 ? 1.05 : index === 3 ? 0.88 : 0.96);
    const lOffset = theme.dark ? (index % 2 === 0 ? 0.025 : -0.02) : (index % 2 === 0 ? -0.008 : 0.012);
    const clampedL = theme.dark ? Math.max(0.14, Math.min(0.44, targetL + lOffset)) : Math.max(0.90, Math.min(0.97, targetL + lOffset));
    return [clampedL, (a / c) * scaled, (b / c) * scaled];
  }) as [OklabTriple, OklabTriple, OklabTriple, OklabTriple];
  const deepBase: OklabTriple = [
    theme.dark ? Math.max(0.15, bgL + 0.03) : Math.max(0.915, Math.min(0.97, bgL - 0.008)),
    bgA * 0.4 + derived[0][1] * 0.28,
    bgB * 0.4 + derived[0][2] * 0.28,
  ];
  return { deepBase, derived };
}

/** Formats an OKLab triple as a CSS `oklch(L C H / alpha)` colour string. */
function toOklchCss([L, a, b]: OklabTriple, alpha = 1): string {
  const C = Math.hypot(a, b);
  const H = ((Math.atan2(b, a) * 180) / Math.PI + 360) % 360;
  return `oklch(${L.toFixed(4)} ${C.toFixed(4)} ${H.toFixed(1)} / ${alpha})`;
}

/** The mean of two OKLab triples. */
const midpoint = (a: OklabTriple, b: OklabTriple): OklabTriple => [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2, (a[2] + b[2]) / 2];

/**
 * The nine control points of the Mesh surface, row by row from the top: the four palette colours in the four corners, the mean of two
 * neighbours on each edge, and the deep base in the middle. The quadratic Bezier surface passes through the corners and bends toward the
 * middle point, so the page shows four glows around a calm centre.
 */
export function meshGrid({ deepBase, derived }: ShaderPalette): readonly OklabTriple[] {
  return [
    derived[0], midpoint(derived[0], derived[1]), derived[1],
    midpoint(derived[0], derived[3]), deepBase, midpoint(derived[1], derived[2]),
    derived[3], midpoint(derived[3], derived[2]), derived[2],
  ];
}

/** The six colours Silk's ribbons run through, from the bottom-left corner to the top-right: the deep base, the four colours, the deep base. */
export function silkStops({ deepBase, derived }: ShaderPalette): readonly OklabTriple[] {
  return [deepBase, derived[0], derived[1], derived[2], derived[3], deepBase];
}

/**
 * Pure CSS `oklch(...)` fallback for `mesh` and `silk`.
 * Paints immediately before the one-shot WebGL2 render finishes, and stays active when WebGL2 is unavailable.
 * Also used to paint the Settings -> Appearance preview swatches without creating WebGL contexts.
 * Mesh is a glow in each corner over the deep base; Silk is one diagonal ramp through the whole palette.
 */
export function cssOklchBackdrop(theme: Theme, kind: ShaderBackgroundKind): string {
  const palette = modernPaletteOklab(theme);
  const { deepBase, derived } = palette;
  if (kind === "silk") {
    const stops = silkStops(palette).map((stop, i) => `${toOklchCss(stop)} ${i * 20}%`);
    return `linear-gradient(45deg in oklch, ${stops.join(", ")})`;
  }
  const corners = [["0% 0%", derived[0]], ["100% 0%", derived[1]], ["100% 100%", derived[2]], ["0% 100%", derived[3]]] as const;
  return [
    ...corners.map(([at, colour]) => `radial-gradient(85% 85% at ${at} in oklch, ${toOklchCss(colour, 0.95)} 0%, ${toOklchCss(colour, 0.4)} 45%, ${toOklchCss(colour, 0)} 100%)`),
    `linear-gradient(${toOklchCss(deepBase)}, ${toOklchCss(deepBase)})`,
  ].join(", ");
}

/** Evaluates a quadratic Bernstein Bezier blend of three OKLab triples at `t in [0, 1]`. */
function bezier3(c0: OklabTriple, c1: OklabTriple, c2: OklabTriple, t: number): [number, number, number] {
  const u = 1 - t;
  const w0 = u * u;
  const w1 = 2 * u * t;
  const w2 = t * t;
  return [
    w0 * c0[0] + w1 * c1[0] + w2 * c2[0],
    w0 * c0[1] + w1 * c1[1] + w2 * c2[1],
    w0 * c0[2] + w1 * c1[2] + w2 * c2[2],
  ];
}

/** The ribbon coordinate of Silk at normalized top-left `(px, py)`: the diagonal position, bent by two sines along the ribbon. */
function silkRibbon(px: number, py: number): number {
  const { a1, f1, p1, a2, f2, p2 } = SILK_WARP;
  const along = (px + py) / 2;
  const across = (px - py + 1) / 2;
  return across + a1 * Math.sin(2 * Math.PI * f1 * along + p1) + a2 * Math.sin(2 * Math.PI * f2 * along + p2);
}

/** Evaluates the exact OKLab colour at normalized top-left coordinate `(px, py)` for `mesh` or `silk` (the same maths as the GLSL below). */
export function evaluateShaderOklab(theme: Theme, kind: ShaderBackgroundKind, px: number, py: number): [number, number, number] {
  const palette = modernPaletteOklab(theme);
  if (kind === "mesh") {
    const grid = meshGrid(palette);
    const r0 = bezier3(grid[0]!, grid[1]!, grid[2]!, px);
    const r1 = bezier3(grid[3]!, grid[4]!, grid[5]!, px);
    const r2 = bezier3(grid[6]!, grid[7]!, grid[8]!, px);
    return bezier3(r0, r1, r2, py);
  }
  const stops = silkStops(palette);
  const f = Math.min(1, Math.max(0, silkRibbon(px, py))) * (stops.length - 1);
  const i = Math.min(stops.length - 2, Math.floor(f));
  const k = f - i;
  const e = k * k * (3 - 2 * k);
  const a = stops[i]!, b = stops[i + 1]!;
  return [a[0] + (b[0] - a[0]) * e, a[1] + (b[1] - a[1]) * e, a[2] + (b[2] - a[2]) * e];
}

/** One sampled point of a shader background, matching `GradientSample` for contrast audits. */
export interface ShaderBackdropSample {
  gradientId: ShaderBackgroundKind;
  xPercent: number;
  yPercent: number;
  colour: string;
}

/**
 * Samples the rendered OKLab `mesh` or `silk` field on a deterministic `(divisions + 1) x (divisions + 1)` grid.
 * Used by D365 contrast audits and `gradientGlass` bounds calculations.
 */
export function sampleShaderBackdrop(theme: Theme, kind: ShaderBackgroundKind, divisions = 24): ShaderBackdropSample[] {
  const steps = Math.max(1, Math.floor(divisions));
  const out: ShaderBackdropSample[] = [];
  for (let yi = 0; yi <= steps; yi++) {
    for (let xi = 0; xi <= steps; xi++) {
      const px = xi / steps;
      const py = yi / steps;
      const lab = evaluateShaderOklab(theme, kind, px, py);
      out.push({ gradientId: kind, xPercent: px * 100, yPercent: py * 100, colour: oklabToHex(lab) });
    }
  }
  return out;
}

/** Computes the dark/light RGB channel bounds of a shader background plus `theme.bg` for `solveGlass`. */
export function shaderBackdropBounds(theme: Theme, kind: ShaderBackgroundKind): BackdropRange {
  const samples = sampleShaderBackdrop(theme, kind, 16);
  const colours: Rgb[] = [hexToRgb(theme.bg), ...samples.map((s) => hexToRgb(s.colour))];
  const minR = Math.min(...colours.map((c) => c[0]));
  const minG = Math.min(...colours.map((c) => c[1]));
  const minB = Math.min(...colours.map((c) => c[2]));
  const maxR = Math.max(...colours.map((c) => c[0]));
  const maxG = Math.max(...colours.map((c) => c[1]));
  const maxB = Math.max(...colours.map((c) => c[2]));
  return { dark: [minR, minG, minB], light: [maxR, maxG, maxB] };
}
