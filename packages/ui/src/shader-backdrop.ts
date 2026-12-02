// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Perceptual OKLab still backgrounds (J1574, #691, D83):
 *
 * - **Mesh** (`mesh`): C-infinity Bernstein 3x3 Bezier surface in OKLab with 1-LSB Interleaved Gradient Noise (IGN)
 *   triangular dithering. Matches Apple's native SwiftUI `MeshGradient(.perceptual)` with one shared 9-point recipe.
 * - **Silk** (`silk`): C-infinity trigonometric domain-warped normalized Gaussian field in OKLab with 1-LSB IGN
 *   triangular dithering.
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
import type { Theme } from "./themes";

/** The two shader-backed background families offered in Settings -> Appearance. */
export type ShaderBackgroundKind = "mesh" | "silk";

/** Deterministic seed shared across themes and techniques so switching stays calm. */
const SHARED_SEED = 42.0;

/** Four anchor positions (in 0..1 top-left UV coordinates) shared across Mesh, Silk and the CSS OKLCH fallback. */
const ANCHORS: ReadonlyArray<readonly [number, number]> = [
  [0.15, 0.20],
  [0.85, 0.16],
  [0.58, 0.88],
  [0.18, 0.82],
];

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

/**
 * Pure CSS `oklch(...)` multi-layer fallback for `mesh` and `silk`.
 * Paints immediately before the one-shot WebGL2 render finishes, and stays active when WebGL2 is unavailable.
 * Also used to paint the Settings -> Appearance preview swatches without creating WebGL contexts.
 */
export function cssOklchBackdrop(theme: Theme, kind: ShaderBackgroundKind): string {
  const { deepBase, derived } = modernPaletteOklab(theme);
  if (kind === "silk") {
    const endBase: OklabTriple = [
      theme.dark ? Math.min(0.44, deepBase[0] + 0.04) : Math.max(0.90, deepBase[0] - 0.015),
      deepBase[1] + derived[2][1] * 0.18,
      deepBase[2] + derived[2][2] * 0.18,
    ];
    return [
      `radial-gradient(125% 90% at 22% 28% in oklch, ${toOklchCss(derived[0], 0.82)} 0%, ${toOklchCss(derived[0], 0.34)} 52%, ${toOklchCss(derived[0], 0)} 92%)`,
      `radial-gradient(115% 95% at 78% 24% in oklch, ${toOklchCss(derived[1], 0.78)} 0%, ${toOklchCss(derived[1], 0.28)} 48%, ${toOklchCss(derived[1], 0)} 88%)`,
      `radial-gradient(120% 105% at 62% 82% in oklch, ${toOklchCss(derived[2], 0.84)} 0%, ${toOklchCss(derived[2], 0.32)} 50%, ${toOklchCss(derived[2], 0)} 90%)`,
      `radial-gradient(108% 92% at 16% 78% in oklch, ${toOklchCss(derived[3], 0.70)} 0%, ${toOklchCss(derived[3], 0.24)} 46%, ${toOklchCss(derived[3], 0)} 86%)`,
      `linear-gradient(132deg in oklch, ${toOklchCss(deepBase, 1)} 0%, ${toOklchCss(endBase, 1)} 100%)`,
    ].join(", ");
  }
  const endBase: OklabTriple = [
    theme.dark ? Math.min(0.44, deepBase[0] + 0.035) : Math.max(0.90, deepBase[0] - 0.015),
    deepBase[1],
    deepBase[2],
  ];
  return [
    `radial-gradient(110% 105% at ${ANCHORS[0]![0] * 100}% ${ANCHORS[0]![1] * 100}% in oklch, ${toOklchCss(derived[0], 0.88)} 0%, ${toOklchCss(derived[0], 0.35)} 48%, ${toOklchCss(derived[0], 0)} 88%)`,
    `radial-gradient(108% 102% at ${ANCHORS[1]![0] * 100}% ${ANCHORS[1]![1] * 100}% in oklch, ${toOklchCss(derived[1], 0.82)} 0%, ${toOklchCss(derived[1], 0.30)} 46%, ${toOklchCss(derived[1], 0)} 86%)`,
    `radial-gradient(115% 110% at ${ANCHORS[2]![0] * 100}% ${ANCHORS[2]![1] * 100}% in oklch, ${toOklchCss(derived[2], 0.86)} 0%, ${toOklchCss(derived[2], 0.34)} 50%, ${toOklchCss(derived[2], 0)} 90%)`,
    `radial-gradient(105% 100% at ${ANCHORS[3]![0] * 100}% ${ANCHORS[3]![1] * 100}% in oklch, ${toOklchCss(derived[3], 0.72)} 0%, ${toOklchCss(derived[3], 0.26)} 45%, ${toOklchCss(derived[3], 0)} 85%)`,
    `linear-gradient(155deg in oklch, ${toOklchCss(deepBase, 1)} 0%, ${toOklchCss(endBase, 1)} 100%)`,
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

/** Evaluates the exact OKLab colour at normalized top-left coordinate `(px, py)` for `mesh` or `silk`. */
export function evaluateShaderOklab(theme: Theme, kind: ShaderBackgroundKind, px: number, py: number, aspect = 16 / 10): [number, number, number] {
  const { deepBase, derived } = modernPaletteOklab(theme);
  if (kind === "mesh") {
    const grid: readonly OklabTriple[] = [
      derived[0], deepBase, derived[1],
      deepBase, derived[0], derived[2],
      derived[3], derived[2], deepBase,
    ];
    const bell = 4 * px * (1 - px) * py * (1 - py);
    let qx = px - (0.58 - 0.5) * bell * 0.72 + 0.045 * Math.sin(py * Math.PI) * Math.cos(px * Math.PI + SHARED_SEED * 0.1);
    let qy = py - (0.42 - 0.5) * bell * 0.72 + 0.038 * Math.sin(px * Math.PI) * Math.sin(py * Math.PI + SHARED_SEED * 0.07);
    qx = Math.max(0, Math.min(1, qx));
    qy = Math.max(0, Math.min(1, qy));
    const r0 = bezier3(grid[0]!, grid[1]!, grid[2]!, qx);
    const r1 = bezier3(grid[3]!, grid[4]!, grid[5]!, qx);
    const r2 = bezier3(grid[6]!, grid[7]!, grid[8]!, qx);
    return bezier3(r0, r1, r2, qy);
  }
  const s = SHARED_SEED;
  const qx = Math.sin(py * 2.1 + s * 0.13) + 0.55 * Math.cos(px * 1.7 - py * 1.3 + s * 0.07);
  const qy = Math.cos(px * 2.0 - s * 0.11) + 0.55 * Math.sin(py * 1.6 + px * 1.2 - s * 0.05);
  const rx = Math.sin((py + 0.28 * qy) * 2.4 + 0.9 + s * 0.09);
  const ry = Math.cos((px + 0.28 * qx) * 2.3 - 0.7 + s * 0.06);
  const wx = px + 0.16 * qx + 0.09 * rx;
  const wy = py + 0.16 * qy + 0.09 * ry;
  let wSum = 0.52;
  let L = deepBase[0] * wSum;
  let a = deepBase[1] * wSum;
  let b = deepBase[2] * wSum;
  const sigma2 = 0.44;
  for (let i = 0; i < 4; i++) {
    const dx = (wx - ANCHORS[i]![0]) * aspect * 0.75;
    const dy = wy - ANCHORS[i]![1];
    const g = Math.exp(-(dx * dx + dy * dy) / sigma2);
    L += derived[i]![0] * g;
    a += derived[i]![1] * g;
    b += derived[i]![2] * g;
    wSum += g;
  }
  return [L / wSum, a / wSum, b / wSum];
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

/** C-infinity Bernstein 3x3 Bezier OKLab surface + 1-LSB IGN triangular dither (SwiftUI MeshGradient parity). */
const FS_MESH = `#version 300 es
precision highp float;
in vec2 uv; out vec4 o;
uniform vec3 grid[9];
uniform vec2 centerPt;
uniform float uSeed;
${COMMON_GLSL}
vec3 bezier3(vec3 c0, vec3 c1, vec3 c2, float t) {
  float u = 1.0 - t;
  return u * u * c0 + 2.0 * u * t * c1 + t * t * c2;
}
void main() {
  vec2 p = vec2(uv.x, 1.0 - uv.y);
  float bell = 4.0 * p.x * (1.0 - p.x) * p.y * (1.0 - p.y);
  vec2 q = p - (centerPt - vec2(0.5)) * bell * 0.72;
  q.x += 0.045 * sin(p.y * 3.14159265) * cos(p.x * 3.14159265 + uSeed * 0.1);
  q.y += 0.038 * sin(p.x * 3.14159265) * sin(p.y * 3.14159265 + uSeed * 0.07);
  q = clamp(q, 0.0, 1.0);
  vec3 r0 = bezier3(grid[0], grid[1], grid[2], q.x);
  vec3 r1 = bezier3(grid[3], grid[4], grid[5], q.x);
  vec3 r2 = bezier3(grid[6], grid[7], grid[8], q.x);
  vec3 lab = bezier3(r0, r1, r2, q.y);
  vec3 srgb = linToSrgb(oklabToLin(lab));
  srgb += triDither(gl_FragCoord.xy) / 255.0;
  o = vec4(clamp(srgb, 0.0, 1.0), 1.0);
}`;

/** C-infinity trigonometric domain-warped normalized Gaussian OKLab field + 1-LSB IGN triangular dither. */
const FS_SILK = `#version 300 es
precision highp float;
in vec2 uv; out vec4 o;
uniform vec3 cBase;
uniform vec3 cols[4];
uniform vec2 anchors[4];
uniform float aspect;
uniform float uSeed;
${COMMON_GLSL}
vec2 silkWarp(vec2 p, float s) {
  vec2 q = vec2(
    sin(p.y * 2.1 + s * 0.13) + 0.55 * cos(p.x * 1.7 - p.y * 1.3 + s * 0.07),
    cos(p.x * 2.0 - s * 0.11) + 0.55 * sin(p.y * 1.6 + p.x * 1.2 - s * 0.05)
  );
  vec2 r = vec2(
    sin((p.y + 0.28 * q.y) * 2.4 + 0.9 + s * 0.09),
    cos((p.x + 0.28 * q.x) * 2.3 - 0.7 + s * 0.06)
  );
  return p + 0.16 * q + 0.09 * r;
}
void main() {
  vec2 p = vec2(uv.x, 1.0 - uv.y);
  vec2 w = silkWarp(p, uSeed);
  float wSum = 0.52;
  vec3 lab = cBase * wSum;
  float sigma2 = 0.44;
  for (int i = 0; i < 4; i++) {
    vec2 d = (w - anchors[i]) * vec2(aspect * 0.75, 1.0);
    float g = exp(-dot(d, d) / sigma2);
    lab += cols[i] * g;
    wSum += g;
  }
  lab /= wSum;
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
  // The fragment shaders and the contrast sampler both output sRGB.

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

  const { deepBase, derived } = modernPaletteOklab(theme);
  if (kind === "mesh") {
    const grid = [
      derived[0], deepBase, derived[1],
      deepBase, derived[0], derived[2],
      derived[3], derived[2], deepBase,
    ].flat();
    gl.uniform3fv(gl.getUniformLocation(program, "grid"), new Float32Array(grid));
    gl.uniform2f(gl.getUniformLocation(program, "centerPt"), 0.58, 0.42);
    gl.uniform1f(gl.getUniformLocation(program, "uSeed"), SHARED_SEED);
  } else {
    gl.uniform3fv(gl.getUniformLocation(program, "cBase"), new Float32Array(deepBase));
    gl.uniform3fv(gl.getUniformLocation(program, "cols"), new Float32Array(derived.flat()));
    gl.uniform2fv(gl.getUniformLocation(program, "anchors"), new Float32Array(ANCHORS.flat()));
    gl.uniform1f(gl.getUniformLocation(program, "aspect"), w / h);
    gl.uniform1f(gl.getUniformLocation(program, "uSeed"), SHARED_SEED);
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

/** Diagnostic snapshot returned by {@link ShaderBackdropHost.state}. */
export interface ShaderBackdropState {
  kind: ShaderBackgroundKind | "none";
  renderedWithWebGL: boolean;
  glContextsReleased: number;
  width: number;
  height: number;
}

/** Handle returned by {@link createShaderBackdropHost}. */
export interface ShaderBackdropHost {
  readonly root: HTMLElement;
  /** Paints `kind` for `theme` once (or hides the backdrop when `kind` is `undefined`). */
  set(theme: Theme, kind: ShaderBackgroundKind | undefined): void;
  /** Current render state for checks and diagnostics. */
  state(): ShaderBackdropState;
  dispose(): void;
}

/**
 * Mounts a decorative, battery-free OKLab shader backdrop layer as the first child of `parent`.
 * Paints the pure CSS OKLCH fallback immediately, draws the WebGL2 still once into a 2D `<canvas>`
 * and releases the WebGL context at once. Re-renders only when theme, kind or settled viewport size changes.
 */
export function createShaderBackdropHost(parent: HTMLElement): ShaderBackdropHost {
  const root = document.createElement("div");
  root.className = "ui-shader-backdrop";
  root.setAttribute("aria-hidden", "true");
  root.hidden = true;
  const fallback = document.createElement("div");
  fallback.className = "ui-shader-backdrop-fallback";
  const canvas = document.createElement("canvas");
  canvas.className = "ui-shader-backdrop-canvas";
  root.append(fallback, canvas);
  parent.prepend(root);

  let currentTheme: Theme | undefined;
  let currentKind: ShaderBackgroundKind | undefined;
  let lastKey = "";
  let renderedWithWebGL = false;
  let glContextsReleased = 0;
  let resizeTimer = 0;

  /** Frees the static pixel buffer when there is no visible shader background. */
  const clearPixels = (): void => {
    clearTimeout(resizeTimer);
    resizeTimer = 0;
    canvas.width = 0;
    canvas.height = 0;
    canvas.hidden = true;
    lastKey = "";
    renderedWithWebGL = false;
  };

  /** Draws only when the rendered background key changes. */
  const draw = (): void => {
    if (!currentTheme || !currentKind || document.hidden) {
      root.hidden = true;
      clearPixels();
      return;
    }
    root.hidden = false;
    root.dataset.bgKind = currentKind;
    fallback.style.backgroundImage = cssOklchBackdrop(currentTheme, currentKind);
    const dpr = Math.min(2, window.devicePixelRatio || 1);
    const rect = parent.getBoundingClientRect();
    const cssW = Math.max(1, Math.round(rect.width || window.innerWidth));
    const cssH = Math.max(1, Math.round(rect.height || window.innerHeight));
    const pxW = Math.round(cssW * dpr);
    const pxH = Math.round(cssH * dpr);
    const key = `${cssOklchBackdrop(currentTheme, currentKind)}|${currentKind}|${pxW}x${pxH}`;
    if (key === lastKey) return;
    lastKey = key;
    const ok = renderShaderToCanvas(currentTheme, currentKind, canvas, pxW, pxH);
    renderedWithWebGL = ok;
    if (ok) glContextsReleased += 1;
    canvas.hidden = !ok;
    root.dataset.webgl = ok ? "released" : "fallback";
    root.dataset.glReleased = String(glContextsReleased);
  };

  /** Coalesces resize bursts into one render after the viewport settles. */
  const onResize = (): void => {
    if (!currentKind || document.hidden) return;
    clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(() => { resizeTimer = 0; draw(); }, 120);
  };
  window.addEventListener("resize", onResize);
  document.addEventListener("visibilitychange", draw);

  return {
    root,
    set(theme, kind) {
      currentTheme = theme;
      currentKind = kind;
      draw();
    },
    state: () => ({
      kind: currentKind ?? "none",
      renderedWithWebGL,
      glContextsReleased,
      width: canvas.width,
      height: canvas.height,
    }),
    dispose() {
      window.removeEventListener("resize", onResize);
      document.removeEventListener("visibilitychange", draw);
      clearPixels();
      root.remove();
    },
  };
}
