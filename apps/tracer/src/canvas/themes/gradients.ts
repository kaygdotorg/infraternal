// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The backgrounds a theme can have (D322 round 2, D338, #323): gradients and solid colours. Pure: a Colour scheme in, CSS images out.
 *
 * Each scheme uses the same nine recipes with its own palette hues. The Medium tones colour the entire canvas and
 * the small preview tiles. Built-in gradients use sRGB interpolation so their stops also bound the colour under blur.
 * Custom gradients keep their chosen stops and angle and interpolate in OKLab.
 */
import { hexToOklab, oklabToHex } from "../../../../../packages/ui/src/color";
import { cssOklchBackdrop, sampleShaderBackdrop } from "../../../../../packages/ui/src/backdrop-colours";
export { shaderBackdropBounds } from "../../../../../packages/ui/src/backdrop-colours";
import { cssPaperBackdrop, isPaperPreset, PAPER_PRESETS, paperColours } from "../../../../../packages/ui/src/backdrop-presets";
export { isPaperPreset, paperBackdropBounds } from "../../../../../packages/ui/src/backdrop-presets";
import { mix, type Theme } from "../../../../../packages/ui/src/themes";
import { CUSTOM_ID, DEFAULT_CUSTOM, DEFAULT_CUSTOM_SOLID, isShaderBackground, MIN_STOPS, SOLID_CUSTOM_ID, type CustomGradient } from "./backgrounds";

// The ids and defaults live in backgrounds.ts (they are on the critical path, this module is not); everything that used to import them from here still can.
export { CUSTOM_ID, DEFAULT_CUSTOM, DEFAULT_CUSTOM_SOLID, DEFAULT_GRADIENT, GRADIENT_IDS, isShaderBackground, isSolid, MAX_STOPS, MIN_STOPS, SHADER_BACKGROUND_IDS, SOLID_CUSTOM_ID, SOLID_IDS, type CustomGradient } from "./backgrounds";

/** A gradient option with its stable id, display label, and CSS image. */
export interface NamedGradient { id: string; name: string; css: string }

/** A solid background option; an empty colour selects the scheme's own background. */
export interface NamedSolid { id: string; name: string; /** "" for the scheme's own colour, else the colour. */ colour: string }

/** One deterministic point in a built-in gradient's rendered colour field, used by the D365 contrast audit. */
export interface GradientSample { gradientId: string; xPercent: number; yPercent: number; colour: string }


/** Where each blob sits (percent of the width and height) for the three colours of a recipe. */
type At = [number, number];
/** Coordinates and palette roles for a named three-colour mesh recipe. */
interface Recipe { id: string; name: string; /** Indices into the scheme's palette. */ colours: [number, number, number]; at: [At, At, At] }

/** The scheme's palette: 0 accent, 1 red, 2 green, 3 yellow, 4 blue, 5 magenta, 6 cyan. */
const palette = (theme: Theme): string[] => [theme.accent, theme.ansi[1], theme.ansi[2], theme.ansi[3], theme.ansi[4], theme.ansi[5], theme.ansi[6]];

/** Shared gradient layouts recoloured from each product scheme's palette. */
const RECIPES: readonly Recipe[] = [
  { id: "aurora", name: "Aurora", colours: [0, 6, 5], at: [[15, 20], [85, 15], [55, 95]] },
  { id: "dusk", name: "Dusk", colours: [5, 1, 0], at: [[10, 85], [90, 60], [50, 5]] },
  { id: "lagoon", name: "Lagoon", colours: [6, 4, 2], at: [[80, 90], [15, 40], [60, 0]] },
  { id: "ember", name: "Ember", colours: [1, 3, 5], at: [[20, 95], [85, 30], [45, 0]] },
  { id: "meadow", name: "Meadow", colours: [2, 6, 3], at: [[10, 20], [90, 80], [50, 65]] },
  { id: "orchid", name: "Orchid", colours: [5, 4, 0], at: [[80, 10], [15, 75], [70, 100]] },
  { id: "sunrise", name: "Sunrise", colours: [3, 1, 0], at: [[85, 95], [20, 10], [55, 50]] },
  { id: "haze", name: "Haze", colours: [4, 3, 0], at: [[25, 30], [80, 70], [55, 5]] },
];

/** The owner-approved Medium tones keep the palette hue and give both dark and light schemes visible colour. */
export function toned(theme: Theme, hex: string): string {
  const [, a, b] = hexToOklab(hex);
  const chroma = Math.hypot(a, b) || 1;
  return oklabToHex([theme.dark ? 0.47 : 0.78, a / chroma * 0.15, b / chroma * 0.15]);
}

/** The colour beneath a mesh, mixed toward its first stop so gaps between the blobs stay coloured. */
const meshBase = (theme: Theme, first: string): string => mix(theme.bg, first, 0.69);

/** Horizon starts closer to the scheme background to keep a clear direction. */
export const horizonBase = (theme: Theme): string => mix(theme.bg, toned(theme, theme.accent), 0.32);

/** Radius and fade used to paint and sample the same recipe. */
const RADIUS = 116, FADE = 0.9;

/** Adds zero alpha to a hex stop so the gradient fades without changing its hue. */
const clear = (hex: string): string => `${hex}00`;

/** Builds a CSS mesh gradient from one recipe and the selected scheme palette. */
function meshOf(theme: Theme, recipe: Recipe): string {
  const colours = palette(theme);
  const layers = recipe.colours.map((index, i) => {
    const c = toned(theme, colours[index]!);
    const [x, y] = recipe.at[i]!;
    return `radial-gradient(${RADIUS}% ${RADIUS}% at ${x}% ${y}% in srgb, ${c} 0%, ${clear(c)} ${FADE * 100}%)`;
  });
  const base = meshBase(theme, toned(theme, colours[recipe.colours[0]]!));
  return [...layers, `linear-gradient(${base}, ${base})`].join(", ");
}

/** The gradients of a scheme, in the order they are offered: Mesh and Silk (OKLab, J1574), the Paper shader presets (J1636), eight radial meshes, and Horizon. */
export function gradientsFor(theme: Theme): NamedGradient[] {
  const shader: NamedGradient[] = [
    { id: "mesh", name: "Mesh", css: cssOklchBackdrop(theme, "mesh") },
    { id: "silk", name: "Silk", css: cssOklchBackdrop(theme, "silk") },
    // A Paper preset's css is its fallback picture; the shader itself is drawn over it by the backdrop host (`paper-shaders.on-demand.ts`).
    ...PAPER_PRESETS.map((preset) => ({ id: preset.id, name: preset.name, css: cssPaperBackdrop(theme, preset.id as Parameters<typeof cssPaperBackdrop>[1]) })),
  ];
  const meshes = RECIPES.map((r) => ({ id: r.id, name: r.name, css: meshOf(theme, r) }));
  const end = toned(theme, theme.accent);
  const start = horizonBase(theme);
  const horizon = `linear-gradient(160deg in srgb, ${start} 15%, ${end} 100%)`;
  return [...shader, ...meshes, { id: "horizon", name: "Horizon", css: horizon }];
}

/**
 * Samples one rendered built-in gradient on a percent grid for contrast audits. Mesh and Silk evaluate their exact
 * OKLab formulas; radial recipes composite each radial layer over the next layer and the mesh base; Horizon samples its
 * sRGB ramp. A 100-step grid includes every whole percentage position and every recipe centre, so the audit reports the
 * worst sampled point for each text role and gradient.
 */
export function sampleGradientBackdrop(theme: Theme, gradientId: string, divisions = 100): GradientSample[] {
  if (isPaperPreset(gradientId)) {
    // A Paper shader mixes its palette only, so its audit samples are the palette colours (the browser check compares real renders with the same bounds).
    const { back, colors } = paperColours(theme);
    return [back, ...colors].map((colour, i) => ({ gradientId, xPercent: i * 25, yPercent: 50, colour }));
  }
  if (isShaderBackground(gradientId)) return sampleShaderBackdrop(theme, gradientId as "mesh" | "silk", divisions);
  const steps = Math.max(1, Math.floor(divisions));
  if (gradientId === "horizon") {
    const start = horizonBase(theme), end = toned(theme, theme.accent);
    // Project the sample onto the CSS gradient line at the 1440 × 900 desktop review aspect ratio.
    const dx = Math.sin(160 * Math.PI / 180) * 1440;
    const dy = -Math.cos(160 * Math.PI / 180) * 900;
    const result: GradientSample[] = [];
    for (let y = 0; y <= steps; y++) for (let x = 0; x <= steps; x++) {
      const xPercent = x * 100 / steps, yPercent = y * 100 / steps;
      const along = (dx * x + dy * y) / ((dx + dy) * steps);
      const progress = Math.max(0, (along - 0.15) / 0.85);
      const colour = mix(start, end, progress);
      result.push({ gradientId, xPercent, yPercent, colour });
    }
    return result;
  }
  const recipe = RECIPES.find((item) => item.id === gradientId);
  if (!recipe) return [];
  const colours = palette(theme);
  const layers = recipe.colours.map((index) => toned(theme, colours[index]!));
  const rgb = (hex: string): [number, number, number] => [1, 3, 5].map((at) => Number.parseInt(hex.slice(at, at + 2), 16) / 255) as [number, number, number];
  const hexOf = (channels: [number, number, number]): string => `#${channels.map((value) => Math.round(Math.max(0, Math.min(1, value)) * 255).toString(16).padStart(2, "0")).join("")}`;
  const stops = recipe.colours.map((_, index) => recipe.at[index]!);
  const base = rgb(meshBase(theme, layers[0]!));
  const output: GradientSample[] = [];
  for (let yi = 0; yi <= steps; yi++) for (let xi = 0; xi <= steps; xi++) {
    const xPercent = xi * 100 / steps, yPercent = yi * 100 / steps;
    let channels = base;
    for (let layer = layers.length - 1; layer >= 0; layer--) {
      const [cx, cy] = stops[layer]!;
      const radius = Math.hypot((xPercent - cx) / RADIUS, (yPercent - cy) / RADIUS);
      const alpha = Math.max(0, Math.min(1, 1 - radius / FADE));
      const foreground = rgb(layers[layer]!);
      channels = channels.map((background, at) => foreground[at]! * alpha + background * (1 - alpha)) as [number, number, number];
    }
    output.push({ gradientId, xPercent, yPercent, colour: hexOf(channels) });
  }
  return output;
}

/** The palette roles a solid colour can come from, with the plain name a tooltip shows. */
const SOLID_ROLES: ReadonlyArray<{ id: string; name: string; index: number }> = [
  { id: "solid-accent", name: "Accent", index: 0 }, { id: "solid-red", name: "Red", index: 1 }, { id: "solid-yellow", name: "Yellow", index: 3 },
  { id: "solid-green", name: "Green", index: 2 }, { id: "solid-cyan", name: "Cyan", index: 6 }, { id: "solid-blue", name: "Blue", index: 4 },
  { id: "solid-magenta", name: "Magenta", index: 5 },
];

/** A solid colour of the scheme: its background with a hue of its palette in it, close enough that the scheme's text keeps its contrast. */
function solidOf(theme: Theme, hex: string): string {
  const bgL = hexToOklab(theme.bg)[0];
  const [, a, b] = hexToOklab(hex);
  return oklabToHex([bgL + (theme.dark ? 0.05 : -0.04), a * 0.5, b * 0.5]);
}

/**
 * The solid colours of a scheme in the order they are offered: its own colour, then one for each hue of its palette. A colour is offered
 * once: Rose Pine's cyan is its accent, and two swatches of one colour would look like a mistake, so that scheme has six.
 */
export function solidsFor(theme: Theme): NamedSolid[] {
  const colours = palette(theme);
  const all = SOLID_ROLES.map((r) => ({ id: r.id, name: r.name, colour: solidOf(theme, colours[r.index]!) }));
  return [{ id: "solid", name: "Default", colour: "" }, ...all.filter((s, i) => all.findIndex((o) => o.colour === s.colour) === i)];
}
/** Every id a solid can have, in order; a scheme whose palette repeats a colour offers fewer (`solidsFor`). */
const flat = (colour: string): string => `linear-gradient(${colour}, ${colour})`;

/** The gradient a theme starts with: the first one, the scheme's own accent with its cyan and magenta. */

/** The person's own gradient: their stops, in OKLab (no grey dip between two bright colours), at their angle. */
export function customGradient(custom: CustomGradient): string {
  const stops = custom.stops.length >= MIN_STOPS ? custom.stops : DEFAULT_CUSTOM.stops;
  return `linear-gradient(${Math.round(custom.angle)}deg in oklab, ${stops.join(", ")})`;
}

/** The CSS image behind a theme's windows, or "" for Solid (the scheme's background alone). */
export function backgroundCss(background: string, custom: CustomGradient, theme: Theme, customSolid: string = DEFAULT_CUSTOM_SOLID): string {
  if (background === "solid") return "";
  if (background === SOLID_CUSTOM_ID) return flat(customSolid);
  if (background.startsWith("solid-")) { const s = solidsFor(theme).find((x) => x.id === background); return s?.colour ? flat(s.colour) : ""; }
  if (background === CUSTOM_ID) return customGradient(custom);
  return (gradientsFor(theme).find((g) => g.id === background) ?? gradientsFor(theme)[0]!).css;
}
