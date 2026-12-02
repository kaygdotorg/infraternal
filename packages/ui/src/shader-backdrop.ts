// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Perceptual OKLab still backgrounds (J1574, #691, D83):
 *
 * - **Mesh** (`mesh`): C-infinity Bernstein 3x3 Bezier surface in OKLab with 1-LSB Interleaved Gradient Noise (IGN)
 *   triangular dithering. The four palette colours sit in the four corners and the deep base in the middle, so it reads as
 *   four glows around a calm centre.
 * - **Silk** (`silk`): wavy diagonal ribbons. The colour runs along the diagonal from bottom-left to top-right through the
 *   whole palette, and a trigonometric warp bends every ribbon the same way. Same dithering. Mesh and Silk share a palette
 *   but not a composition (owner, 2026-12-02: "Mesh and Silk look the same").
 *
 * Battery and lifecycle rules (D83, D422):
 * - Drawn **once** into an offscreen WebGL2 canvas, copied once into a static 2D `<canvas>` (no slow PNG encode), and
 *   the WebGL context is released immediately via `WEBGL_lose_context`.
 * - Zero `requestAnimationFrame` loops, zero idle timers, zero motion.
 * - Pure CSS `oklch(...)` multi-layer gradient renders immediately on first paint and serves as the no-WebGL2 fallback.
 * - Light themes target OKLab lightness `L >= 0.90` so all four UI text roles (`fg`, `fg2`, `accent`, `ok`) stay at or
 *   above 4.5:1 contrast across every colour scheme (D365).
 */
import { hexToOklab, oklabToHex } from "./color";
import { hexToRgb, type BackdropRange, type Rgb } from "./glass-rules.on-demand";
import type { BackdropMotion } from "./backdrop-motion";
import type { Theme } from "./themes";

/** The two shader-backed background families offered in Settings -> Appearance. */
export type ShaderBackgroundKind = "mesh" | "silk";


/** The ribbon warp of Silk: amplitude and spatial frequency of the two sine terms, and their phases. Shared by the evaluator and the GLSL. */
const SILK_WARP = { a1: 0.11, f1: 1.0, p1: 1.3, a2: 0.045, f2: 2.3, p2: 0.4 } as const;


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

/** Full-screen triangle vertex shader passing `uv in [0, 1]`. */
const VERTEX_SHADER = `#version 300 es
in vec2 p; out vec2 uv;
void main() { uv = p * 0.5 + 0.5; gl_Position = vec4(p, 0.0, 1.0); }`;

/** Shared OKLab -> linear sRGB -> sRGB and 1-LSB IGN triangular dithering functions. */
const COMMON_GLSL = `
vec3 oklabToLin(vec3 c) {
  float l_ = c.x + 0.3963377774 * c.y + 0.2158037573 * c.z;
  float m_ = c.x - 0.1055613458 * c.y - 0.0638541728 * c.z;
  float s_ = c.x - 0.0894841775 * c.y - 1.2914855480 * c.z;
  float l = l_*l_*l_, m = m_*m_*m_, s = s_*s_*s_;
  return vec3(
    +4.0767416621 * l - 3.3077115913 * m + 0.2309699292 * s,
    -1.2684380046 * l + 2.6097574011 * m - 0.3413193965 * s,
    -0.0041960863 * l - 0.7034186147 * m + 1.7076147010 * s
  );
}
vec3 linToSrgb(vec3 c) {
  c = clamp(c, 0.0, 1.0);
  vec3 lo = 12.92 * c;
  vec3 hi = 1.055 * pow(c, vec3(1.0 / 2.4)) - 0.055;
  return mix(lo, hi, step(vec3(0.0031308), c));
}
float ign(vec2 p) {
  return fract(52.9829189 * fract(dot(p, vec2(0.06711056, 0.00583715))));
}
float triDither(vec2 p) {
  return (ign(p) + ign(p + vec2(17.0, 31.0))) - 1.0;
}
`;

/** C-infinity Bernstein 3x3 Bezier OKLab surface + 1-LSB IGN triangular dither. */
const FS_MESH = `#version 300 es
precision highp float;
in vec2 uv; out vec4 o;
uniform vec3 grid[9];
${COMMON_GLSL}
vec3 bezier3(vec3 c0, vec3 c1, vec3 c2, float t) {
  float u = 1.0 - t;
  return u * u * c0 + 2.0 * u * t * c1 + t * t * c2;
}
void main() {
  vec2 q = vec2(uv.x, 1.0 - uv.y);
  vec3 r0 = bezier3(grid[0], grid[1], grid[2], q.x);
  vec3 r1 = bezier3(grid[3], grid[4], grid[5], q.x);
  vec3 r2 = bezier3(grid[6], grid[7], grid[8], q.x);
  vec3 lab = bezier3(r0, r1, r2, q.y);
  vec3 srgb = linToSrgb(oklabToLin(lab));
  srgb += triDither(gl_FragCoord.xy) / 255.0;
  o = vec4(clamp(srgb, 0.0, 1.0), 1.0);
}`;

/** Diagonal ribbons: a warped diagonal coordinate looks up a smooth six-stop ramp in OKLab, then 1-LSB IGN triangular dither. */
const FS_SILK = `#version 300 es
precision highp float;
in vec2 uv; out vec4 o;
uniform vec3 stops[6];
uniform vec3 warp1;
uniform vec3 warp2;
${COMMON_GLSL}
void main() {
  vec2 p = vec2(uv.x, 1.0 - uv.y);
  float along = (p.x + p.y) * 0.5;
  float across = (p.x - p.y + 1.0) * 0.5;
  float t = across + warp1.x * sin(6.28318530718 * warp1.y * along + warp1.z) + warp2.x * sin(6.28318530718 * warp2.y * along + warp2.z);
  float f = clamp(t, 0.0, 1.0) * 5.0;
  int i = int(min(floor(f), 4.0));
  float k = f - float(i);
  k = k * k * (3.0 - 2.0 * k);
  vec3 lab = mix(stops[i], stops[i + 1], k);
  vec3 srgb = linToSrgb(oklabToLin(lab));
  srgb += triDither(gl_FragCoord.xy) / 255.0;
  o = vec4(clamp(srgb, 0.0, 1.0), 1.0);
}`;

/**
 * Renders one still frame of `mesh` or `silk` via WebGL2, copies the pixels into `target` (a static 2D canvas),
 * deletes all GL objects, and immediately releases the WebGL2 context via `WEBGL_lose_context`.
 * Returns `true` when WebGL2 succeeded and released cleanly, or `false` to leave the CSS OKLCH fallback visible.
 */
export function renderShaderToCanvas(
  theme: Theme,
  kind: ShaderBackgroundKind,
  target: HTMLCanvasElement,
  pixelWidth: number,
  pixelHeight: number,
): boolean {
  const w = Math.max(1, Math.round(pixelWidth));
  const h = Math.max(1, Math.round(pixelHeight));
  const glCanvas = document.createElement("canvas");
  glCanvas.width = w;
  glCanvas.height = h;
  const gl = glCanvas.getContext("webgl2", { preserveDrawingBuffer: true, antialias: false, powerPreference: "low-power" });
  if (!gl) return false;
  if ("drawingBufferColorSpace" in gl) {
    try { (gl as WebGL2RenderingContext & { drawingBufferColorSpace: string }).drawingBufferColorSpace = "display-p3"; } catch { /* sRGB default */ }
  }
  const lose = (): void => {
    gl.getExtension("WEBGL_lose_context")?.loseContext();
    glCanvas.width = 0;
    glCanvas.height = 0;
  };
  const compile = (type: number, source: string): WebGLShader | undefined => {
    const shader = gl.createShader(type);
    if (!shader) return undefined;
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) { gl.deleteShader(shader); return undefined; }
    return shader;
  };
  const vs = compile(gl.VERTEX_SHADER, VERTEX_SHADER);
  const fs = compile(gl.FRAGMENT_SHADER, kind === "mesh" ? FS_MESH : FS_SILK);
  const program = gl.createProgram();
  if (!vs || !fs || !program) {
    if (vs) gl.deleteShader(vs);
    if (fs) gl.deleteShader(fs);
    if (program) gl.deleteProgram(program);
    lose();
    return false;
  }
  gl.attachShader(program, vs);
  gl.attachShader(program, fs);
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    gl.deleteProgram(program);
    lose();
    return false;
  }
  const buffer = gl.createBuffer();
  if (!buffer) {
    gl.deleteShader(vs);
    gl.deleteShader(fs);
    gl.deleteProgram(program);
    lose();
    return false;
  }
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const loc = gl.getAttribLocation(program, "p");
  gl.enableVertexAttribArray(loc);
  gl.vertexAttribPointer(loc, 2, gl.FLOAT, false, 0, 0);
  gl.useProgram(program);

  const palette = modernPaletteOklab(theme);
  if (kind === "mesh") {
    gl.uniform3fv(gl.getUniformLocation(program, "grid"), new Float32Array(meshGrid(palette).flat()));
  } else {
    const { a1, f1, p1, a2, f2, p2 } = SILK_WARP;
    gl.uniform3fv(gl.getUniformLocation(program, "stops"), new Float32Array(silkStops(palette).flat()));
    gl.uniform3f(gl.getUniformLocation(program, "warp1"), a1, f1, p1);
    gl.uniform3f(gl.getUniformLocation(program, "warp2"), a2, f2, p2);
  }
  gl.viewport(0, 0, w, h);
  gl.drawArrays(gl.TRIANGLES, 0, 3);

  target.width = w;
  target.height = h;
  const ctx2d = target.getContext("2d");
  const copied = Boolean(ctx2d);
  if (ctx2d) ctx2d.drawImage(glCanvas, 0, 0);

  gl.deleteBuffer(buffer);
  gl.deleteShader(vs);
  gl.deleteShader(fs);
  gl.deleteProgram(program);
  lose();
  return copied;
}

/** What a shader background host paints: the CSS picture (always) and, for a shader preset, which shader draws over it. */
export interface BackdropSpec {
  /** The page's CSS background image: a gradient, a flat colour, or the fallback picture of a shader preset. */
  css: string;
  /** The shader preset drawn over `css`: `mesh` or `silk` here, or the id of a Paper preset (drawn by the {@link PaperDriver}). */
  kind?: string;
}

/** A Paper preset that is moving: it draws frames into the host's canvas until stopped. */
export interface PaperAnimation {
  /** Stops drawing and frees the WebGL context. The last frame stays in the canvas. */
  stop(): void;
  /** How many frames have been drawn so far. */
  frames(): number;
}

/**
 * The part of the Paper presets the host needs. It is implemented in the app (`paper-shaders.on-demand.ts`) because the shaders
 * come from a third-party package that `packages/ui` does not depend on.
 */
export interface PaperDriver {
  /**
   * Draws one still frame of preset `id` into `target` and frees the WebGL context. The picture is laid out for a page of
   * `cssWidth` by `cssHeight` and drawn with at most `maxPixels` pixels, so a small `target` shows the whole page in miniature.
   * Resolves `false` when WebGL2 is not available or the page is hidden.
   */
  still(theme: Theme, id: string, target: HTMLCanvasElement, cssWidth: number, cssHeight: number, maxPixels: number): Promise<boolean>;
  /** Starts moving preset `id` into `target` (same layout rules as `still`) at no more than {@link MAX_BACKDROP_FPS} frames a second; `undefined` when WebGL2 is not available. */
  animate(theme: Theme, id: string, target: HTMLCanvasElement, cssWidth: number, cssHeight: number, maxPixels: number): PaperAnimation | undefined;
}

/** A page background is drawn with at most this many pixels, whatever the screen: it is soft, and the canvas is stretched to the page. */
export const PAGE_BACKDROP_PIXELS = 1_000_000;

/** A moving background never draws more than this many frames a second (owner, 2026-12-02: "at most 30 fps"). */
export const MAX_BACKDROP_FPS = 30;

/** What a host needs from the page beyond its parent element. */
export interface ShaderBackdropOptions {
  /** Loads the Paper driver; called the first time a Paper preset is shown. Leave out where Paper presets are not offered. */
  paper?: () => Promise<PaperDriver>;
  /** When the background may move. Leave out for stills only. */
  motion?: BackdropMotion;
}

/** Diagnostic snapshot returned by {@link ShaderBackdropHost.state}. */
export interface ShaderBackdropState {
  kind: string;
  renderedWithWebGL: boolean;
  glContextsReleased: number;
  width: number;
  height: number;
  /** True while a Paper preset draws frames. */
  moving: boolean;
  /** How many moving frames have been drawn since the host was made. */
  frames: number;
}

/** Handle returned by {@link createShaderBackdropHost}. */
export interface ShaderBackdropHost {
  readonly root: HTMLElement;
  /** Paints `spec` for `theme` (or hides the backdrop when `spec` is `undefined`). Cheap when nothing changed. */
  set(theme: Theme, spec: BackdropSpec | undefined): void;
  /** Current render state for checks and diagnostics. */
  state(): ShaderBackdropState;
  /** Resolves when the shader of the last {@link set} has drawn (at once for a CSS-only background). */
  settled(): Promise<void>;
  dispose(): void;
}

/**
 * Mounts a decorative backdrop layer as the first child of `parent`. It paints `spec.css` at once (a gradient, a colour, or the
 * fallback of a shader preset) and, for a shader preset, draws the shader over it into a static 2D `<canvas>` and releases the
 * WebGL context. A Paper preset also moves when `options.motion` says so, at no more than {@link MAX_BACKDROP_FPS}, holding one
 * WebGL context while it does. Re-renders only when theme, preset, colours or the settled viewport size change.
 *
 * What wakes this up: `set`, the window `resize` (settled 120 ms), and `options.motion`'s three events. While still, no timer,
 * no animation frame and no WebGL context exists.
 */
export function createShaderBackdropHost(parent: HTMLElement, options: ShaderBackdropOptions = {}): ShaderBackdropHost {
  const root = document.createElement("div");
  root.className = "ui-shader-backdrop";
  root.setAttribute("aria-hidden", "true");
  root.hidden = true;
  const fallback = document.createElement("div");
  fallback.className = "ui-shader-backdrop-fallback";
  const canvas = document.createElement("canvas");
  canvas.className = "ui-shader-backdrop-canvas";
  canvas.hidden = true;
  root.append(fallback, canvas);
  parent.prepend(root);

  let currentTheme: Theme | undefined;
  let currentSpec: BackdropSpec | undefined;
  let lastKey = "";
  let renderedWithWebGL = false;
  let glContextsReleased = 0;
  let resizeTimer = 0;
  let animation: PaperAnimation | undefined;
  /** Frames drawn by animations that have stopped. */
  let frames = 0;
  /** Counts draws, so a Paper still that finishes after a newer request is dropped. */
  let generation = 0;
  let pending: Promise<void> = Promise.resolve();
  let driver: Promise<PaperDriver> | undefined;

  const stopAnimation = (): void => {
    if (animation) { frames += animation.frames(); animation.stop(); }
    animation = undefined;
    delete root.dataset.moving;
  };

  /** The Paper preset whose still is on screen, once drawn: what {@link reconcile} may start moving. */
  let ready: { paper: PaperDriver; theme: Theme; kind: string; cssW: number; cssH: number } | undefined;

  /** Cancels stale renders and releases the backing store while no shader can show. */
  const clearPixels = (): void => {
    generation++;
    ready = undefined;
    stopAnimation();
    clearTimeout(resizeTimer);
    resizeTimer = 0;
    canvas.width = canvas.height = 0;
    canvas.hidden = true;
    renderedWithWebGL = false;
    delete root.dataset.webgl;
    lastKey = "";
    pending = Promise.resolve();
  };

  /** Starts or stops the movement so it matches what the motion state allows. Only reacts to a change; nothing runs in between. */
  const reconcile = (): void => {
    if (!ready) return;
    const allowed = options.motion?.moving() ?? false;
    if (allowed && !animation) {
      animation = ready.paper.animate(ready.theme, ready.kind, canvas, ready.cssW, ready.cssH, PAGE_BACKDROP_PIXELS);
      if (animation) root.dataset.moving = "";
    } else if (!allowed && animation) stopAnimation();
  };

  const draw = (): void => {
    if (!currentTheme || !currentSpec) {
      root.hidden = true;
      clearPixels();
      return;
    }
    const theme = currentTheme;
    const { css, kind } = currentSpec;
    root.hidden = false;
    root.dataset.bgKind = kind ?? "css";
    fallback.style.backgroundImage = css;
    if (!kind || document.hidden) {
      clearPixels();
      return;
    }
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const rect = parent.getBoundingClientRect();
    const cssW = Math.max(1, Math.round(rect.width || window.innerWidth));
    const cssH = Math.max(1, Math.round(rect.height || window.innerHeight));
    const pxW = Math.round(cssW * dpr);
    const pxH = Math.round(cssH * dpr);
    // The palette is part of the key: a custom theme edited in place keeps its name but not its colours.
    const key = `${theme.name}|${theme.bg}|${theme.accent}|${theme.ansi[4]}|${theme.ansi[5]}|${theme.ansi[6]}|${kind}|${pxW}x${pxH}`;
    if (key === lastKey) { reconcile(); return; }
    lastKey = key;
    ready = undefined;
    stopAnimation();
    canvas.hidden = true;
    const mine = ++generation;
    if (isOklab(kind)) {
      const ok = renderShaderToCanvas(theme, kind, canvas, pxW, pxH);
      renderedWithWebGL = ok;
      if (ok) glContextsReleased += 1;
      canvas.hidden = !ok;
      root.dataset.webgl = ok ? "released" : "fallback";
      root.dataset.glReleased = String(glContextsReleased);
      pending = Promise.resolve();
      return;
    }
    if (!options.paper) { canvas.hidden = true; return; }
    driver ??= options.paper();
    pending = driver.then(async (paper) => {
      if (mine !== generation) return;
      // A still may await texture load. Its pixels must not reach a newer preset or a closed page.
      const image = document.createElement("canvas");
      let ok = await paper.still(theme, kind, image, cssW, cssH, PAGE_BACKDROP_PIXELS);
      if (mine !== generation) { image.width = image.height = 0; return; }
      if (ok) {
        canvas.width = image.width;
        canvas.height = image.height;
        const target = canvas.getContext("2d");
        if (target) target.drawImage(image, 0, 0);
        else ok = false;
      }
      image.width = image.height = 0;
      // A failed still (no WebGL2, or a hidden page) forgets its key, so the next motion event tries again.
      if (!ok) lastKey = "";
      renderedWithWebGL = ok;
      if (ok) glContextsReleased += 1;
      canvas.hidden = !ok;
      root.dataset.webgl = ok ? "released" : "fallback";
      root.dataset.glReleased = String(glContextsReleased);
      if (ok) { ready = { paper, theme, kind, cssW, cssH }; reconcile(); }
    }).catch(() => {
      driver = undefined;
      if (mine === generation) { clearPixels(); root.dataset.webgl = "fallback"; }
    });
  };

  const isOklab = (kind: string): kind is ShaderBackgroundKind => kind === "mesh" || kind === "silk";

  const onResize = (): void => {
    if (!currentSpec?.kind || document.hidden) return;
    clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(() => { resizeTimer = 0; draw(); }, 120);
  };
  window.addEventListener("resize", onResize);
  /** Visibility controls pixel storage even on a browser with no Battery Status API. */
  const visibility = (): void => { if (document.hidden) clearPixels(); else if (currentSpec?.kind) draw(); };
  document.addEventListener("visibilitychange", visibility);
  const offMotion = options.motion?.onChange(reconcile);

  return {
    root,
    set(theme, spec) {
      currentTheme = theme;
      currentSpec = spec;
      draw();
    },
    state: () => ({
      kind: currentSpec?.kind ?? "none",
      renderedWithWebGL,
      glContextsReleased,
      width: canvas.width,
      height: canvas.height,
      moving: animation !== undefined,
      frames: frames + (animation?.frames() ?? 0),
    }),
    settled: () => pending,
    dispose() {
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", visibility);
      offMotion?.();
      clearPixels();
      root.remove();
    },
  };
}
