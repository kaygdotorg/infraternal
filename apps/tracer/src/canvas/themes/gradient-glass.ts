// SPDX-License-Identifier: AGPL-3.0-only
/** Solves contrast for the translucent window and card materials over built-in gradients (D365, #694). */
import { GLASS_CEILING, MAX_DRIFT, MAX_SHIFT, glassColours, glassFills, glassRoles, hexToRgb, solveGlass, type BackdropRange, type GlassSolution, type Rgb } from "../../../../../packages/ui/src/glass-rules.on-demand";
import { glassTint, mix, type Ansi, type Theme } from "../../../../../packages/ui/src/themes";
import { gradientsFor, isPaperPreset, paperBackdropBounds, shaderBackdropBounds, solidsFor } from "./gradients";
import { ANY_BACKDROP, rgbToHex } from "../../../../../packages/ui/src/glass-contrast";
import { isSolid, PICTURE_ID, SOLID_CUSTOM_ID } from "./backgrounds";

/** The two glass materials and the terminal palette repaired against the window. */
export interface GradientGlass {
  range: BackdropRange;
  window: GlassSolution;
  overlay: GlassSolution;
  palette: Theme;
}

/** Reuses answers when the same look is drawn in Settings and on the canvas. */
const materials = new Map<string, GradientGlass>();

/** Only the mounted shell provides picture data. The canvas never loads its browser-local store. */
let pictureLook: ((theme: Theme, tint: number) => GradientGlass | undefined) | undefined;

/** Binds the opt-in picture solver for the lifetime of one shell. */
export function bindPictureLook(solve: NonNullable<typeof pictureLook>): () => void {
  pictureLook = solve;
  return () => { if (pictureLook === solve) pictureLook = undefined; };
}

/** Backdrop bounds depend on colors and background only, even as the tint slider moves. */
const ranges = new WeakMap<Theme, Map<string, BackdropRange>>();

/** Bounds all sRGB mixtures of the stops under blur. Include the scheme background for cards that overlap a window. */
function bounds(stops: string[]): BackdropRange {
  const colours = stops.map(hexToRgb);
  const corner = (pick: (...channels: number[]) => number): Rgb => [
    pick(...colours.map(([r]) => r)), pick(...colours.map(([, g]) => g)), pick(...colours.map(([, , b]) => b)),
  ];
  return { dark: corner(Math.min), light: corner(Math.max) };
}

/** Computes a backdrop range once per scheme and built-in background. */
function rangeOf(theme: Theme, gradient: string): BackdropRange | undefined {
  let cache = ranges.get(theme);
  const previous = cache?.get(gradient);
  if (previous) return previous;
  const image = gradientsFor(theme).find((row) => row.id === gradient)?.css;
  if (!image) return undefined;
  const range = isPaperPreset(gradient) ? paperBackdropBounds(theme)
    : gradient === "mesh" || gradient === "silk" ? shaderBackdropBounds(theme, gradient)
      : bounds([theme.bg, ...(image.match(/#[a-f0-9]{6}(?![a-f0-9])/gi) ?? [])]);
  if (!cache) { cache = new Map(); ranges.set(theme, cache); }
  cache.set(gradient, range);
  return range;
}

/** The colours a terminal can use as foreground over its transparent window. */
function terminalPalette(theme: Theme, colours: Record<string, string>): Theme {
  const names = ["black", "red", "green", "yellow", "blue", "magenta", "cyan", "white"];
  const ansi = (prefix: string, otherwise: Ansi): Ansi => names.map((name, index) => colours[`${prefix} ${name}`] ?? otherwise[index]!) as Ansi;
  return { ...theme, fg: colours.fg!, fg2: colours.fg2!, fg3: colours.fg3!, accent: colours.accent!, ok: colours.ok!,
    ansi: ansi("ansi", theme.ansi), bright: ansi("bright", theme.bright) };
}

/** ANSI colours are drawn over the terminal floor. Interactive fills apply to the interface roles. */
export const isTerminalRole = (role: string): boolean => role.startsWith("ansi ") || role.startsWith("bright ");

/** Keep the safe glass tint. Control text can gain lightness over its hover and selection fills. */
function solveWindow(theme: Theme, nominal: number, range: BackdropRange): GlassSolution {
  const all = [...glassColours.rolesOf(theme), { role: "secondary", colour: mix(theme.fg, theme.bg, 0.2), need: 4.5 }];
  const tint = hexToRgb(theme.bg);
  const limits = { range, maxAlpha: GLASS_CEILING, maxShift: MAX_SHIFT, maxDrift: MAX_DRIFT };
  const base = solveGlass(tint, nominal, theme.dark, all, limits);
  const ui = all.filter(({ role }) => !isTerminalRole(role)).map(({ role }) => ({ role, colour: base.colours[role]!, need: 4.5 }));
  // Keep the palette's shift limit for terminal colours. Interface colours can move further to keep glass over a selected row.
  const controls = solveGlass(tint, base.alpha, theme.dark, ui, { ...limits, maxShift: 1, fills: glassFills(theme) });
  return { ...controls, raised: controls.alpha > nominal, colours: { ...base.colours, ...controls.colours } };
}

/**
 * The one colour behind the windows when the background is an extra solid ("solid-<role>" or "solid-custom"), else undefined.
 * The scheme's own solid ("solid") is not one: the window is the scheme's colour over itself, which its audit already covers.
 */
function extraSolid(theme: Theme, background: string, customSolid: string): string | undefined {
  if (background === "solid" || !isSolid(background)) return undefined;
  if (background === SOLID_CUSTOM_ID) return customSolid;
  return solidsFor(theme).find((row) => row.id === background)?.colour || undefined;
}

/**
 * Finds the lowest safe tint at or above the look's requested tint. A solid colour is a backdrop of one colour (a blur of it is itself),
 * so it is solved like a gradient whose stops are all that colour; `customSolid` is the person's own colour for "solid-custom". The scheme's
 * own solid and a person's own gradient use their existing materials. Keep a separate card answer because a floating card's tint is lighter and has interactive fills.
 */
export function gradientGlass(theme: Theme, gradient: string, tint: number, customSolid = ""): GradientGlass | undefined {
  if (tint === 100) return undefined;
  if (gradient === PICTURE_ID) return pictureLook?.(theme, tint);
  const flat = extraSolid(theme, gradient, customSolid);
  const key = `${theme.name}|${gradient}${flat ? `|${flat}` : ""}|${tint}`;
  const saved = materials.get(key);
  if (saved) return saved;
  const range = flat ? bounds([theme.bg, flat]) : rangeOf(theme, gradient);
  if (!range) return undefined;
  const solution = solveFor(theme, tint, range);
  if (materials.size >= 512) materials.clear();
  materials.set(key, solution);
  return solution;
}

/** Solves both glass materials against the same backdrop range. */
function solveFor(theme: Theme, tint: number, range: BackdropRange): GradientGlass {
  const limits = { range, maxAlpha: GLASS_CEILING, maxShift: MAX_SHIFT, maxDrift: MAX_DRIFT };
  const nominal = tint / 100;
  const window = solveWindow(theme, nominal, range);
  const overlay = solveGlass(hexToRgb(glassTint(theme)), nominal, theme.dark, glassRoles(theme), { ...limits, fills: glassFills(theme) });
  return { window, overlay, range, palette: terminalPalette(theme, window.colours) };
}
/**
 * The glass for a Picture background. `range` is the picture's own widest colours (`rangeOfPixels`), or unknown (anything may be behind) until it is
 * loaded. A Fit picture also shows the scheme's colour around it, so that colour joins the range.
 */
export function pictureGlass(theme: Theme, tint: number, range: BackdropRange | undefined, fit: boolean): GradientGlass | undefined {
  if (tint === 100) return undefined;
  const behind = range ? bounds([rgbToHex(range.dark), rgbToHex(range.light), ...(fit ? [theme.bg] : [])]) : ANY_BACKDROP;
  const key = `${theme.name}|picture|${tint}|${behind.dark.join(",")};${behind.light.join(",")}`;
  const saved = materials.get(key);
  if (saved) return saved;
  const solution = solveFor(theme, tint, behind);
  if (materials.size >= 512) materials.clear();
  materials.set(key, solution);
  return solution;
}
