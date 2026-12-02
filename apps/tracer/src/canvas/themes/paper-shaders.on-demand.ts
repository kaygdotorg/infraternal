// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Paper shader presets of the background picker (#691, J1636): the shader code and the way the page draws it.
 *
 * The shaders come from `@paper-design/shaders` (Apache-2.0, https://shaders.paper.design; its NOTICE is in THIRD_PARTY_NOTICES.md).
 * This module imports only the seven fragment shaders it uses and `ShaderMount`, so the bundler leaves out the rest of the package
 * (it declares `sideEffects: false`). The module loads on demand, the first time a Paper preset is shown or a picker tile is drawn;
 * `onDemand` names it so the transfer gate (D188) keeps it off the critical path.
 *
 * What it draws and with which colours: every preset mixes the theme's {@link paperColours} (a deep back colour and four
 * theme-hue colours), so a preset follows the colour scheme and its pixels stay inside `paperBackdropBounds` (D365 contrast).
 * Grain is left at zero in every preset: the theme's own Grain slider is the only grain.
 *
 * Still and moving (D83, D422, owner 2026-12-02: "always battery-optimised"):
 * - {@link still} mounts a shader, draws one frame at a fixed time, copies it into a plain 2D canvas and frees the WebGL context.
 *   A page at rest holds no context, no timer and no animation frame.
 * - {@link PaperDriver.start} keeps one context and draws frames into the same 2D canvas from a timer that never fires more often than
 *   {@link MAX_BACKDROP_FPS}. `ShaderMount` runs with speed 0, so its own animation-frame loop never starts. The caller stops it
 *   when the device is on battery, the page is hidden, reduced motion is on or another background is picked.
 * - A tile of the picker is a still of the same shader at the page's layout, drawn small (`maxPixels`), so it is a true miniature.
 */
import {
  ShaderFitOptions, ShaderMount, defaultObjectSizing, defaultPatternSizing, getShaderColorFromString,
  GrainGradientShapes, WarpPatterns,
  grainGradientFragmentShader, metaballsFragmentShader, simplexNoiseFragmentShader, smokeRingFragmentShader,
  staticRadialGradientFragmentShader, swirlFragmentShader, warpFragmentShader,
  type ShaderMountUniforms, type ShaderSizingParams,
} from "@paper-design/shaders";
import { MAX_BACKDROP_FPS, type PaperAnimation, type PaperDriver } from "../../../../../packages/ui/src/shader-backdrop";
import { paperColours, type PaperColours, type PaperId } from "../../../../../packages/ui/src/backdrop-presets";
import type { Theme } from "../../../../../packages/ui/src/themes";

/** What one preset needs to be drawn: its shader, its uniforms for a palette, where in its animation the still is, and how fast it moves. */
interface Scene {
  fragment: string;
  /** Milliseconds into the animation the still is taken at: chosen where the composition is calm and balanced. */
  frame: number;
  /** Animation milliseconds that pass for every real millisecond while moving. Chosen so the change in two seconds is plain to see (`lab.ts motion` measures it). */
  speed: number;
  noise?: true;
  uniforms(colours: PaperColours, noise: HTMLImageElement | undefined): ShaderMountUniforms;
  /**
   * For a shader that has no time input of its own: the uniforms to change `t` seconds into the movement. When present, a moving frame
   * sets these instead of the frame time.
   */
  drive?(t: number): ShaderMountUniforms;
}

/** Colours as the shader wants them: four floats each. */
const rgba = (hex: string): number[] => getShaderColorFromString(hex);
/** A colour list as the shader wants it. */
const list = (hexes: readonly string[]): number[][] => hexes.map(rgba);

/** The sizing uniforms every Paper shader takes, from the library's defaults for an object or a pattern and what a preset overrides. */
function sizing(base: Required<ShaderSizingParams>, over: ShaderSizingParams = {}): ShaderMountUniforms {
  const s = { ...base, ...over };
  return {
    u_fit: ShaderFitOptions[s.fit], u_scale: s.scale, u_rotation: s.rotation, u_offsetX: s.offsetX, u_offsetY: s.offsetY,
    u_originX: s.originX, u_originY: s.originY, u_worldWidth: s.worldWidth, u_worldHeight: s.worldHeight,
  };
}
/** Object shaders fill the page (cover) instead of fitting a box inside it. */
const OBJECT = { ...defaultObjectSizing, fit: "cover" } as const;

/** The presets. A preset not listed here has no shader (the OKLab presets are drawn elsewhere). */
const SCENES: Record<PaperId, Scene> = {
  marble: {
    noise: true,
    fragment: warpFragmentShader, frame: 9000, speed: 2,
    uniforms: (c, noise) => ({
      ...sizing(defaultPatternSizing, { scale: 1 }),
      u_colors: list([c.back, c.colors[0], c.back, c.colors[2], c.colors[1]]), u_colorsCount: 5,
      u_proportion: 0.45, u_softness: 1, u_shape: WarpPatterns.checks, u_shapeScale: 0.03, u_distortion: 0.2, u_swirl: 0.5, u_swirlIterations: 10,
      ...(noise ? { u_noiseTexture: noise } : {}),
    }),
  },
  whirl: {
    fragment: swirlFragmentShader, frame: 5000, speed: 1.5,
    uniforms: (c) => ({
      ...sizing(OBJECT, { scale: 1.6 }),
      u_colorBack: rgba(c.back), u_colors: list([c.colors[0], c.colors[1], c.colors[3]]), u_colorsCount: 3,
      u_bandCount: 4, u_twist: 0.2, u_center: 0.25, u_proportion: 0.5, u_softness: 1, u_noiseFrequency: 0.3, u_noise: 0.15,
    }),
  },
  dust: {
    noise: true,
    fragment: grainGradientFragmentShader, frame: 3000, speed: 2.5,
    uniforms: (c, noise) => ({
      ...sizing(OBJECT),
      u_colorBack: rgba(c.back), u_colors: list([c.colors[0], c.colors[1], c.colors[2], c.colors[3]]), u_colorsCount: 4,
      u_softness: 1, u_intensity: 0.7, u_noise: 0, u_shape: GrainGradientShapes.wave, ...(noise ? { u_noiseTexture: noise } : {}),
    }),
  },
  lava: {
    noise: true,
    fragment: metaballsFragmentShader, frame: 6000, speed: 1.2,
    uniforms: (c, noise) => ({
      ...sizing(OBJECT),
      u_colorBack: rgba(c.back), u_colors: list([c.colors[0], c.colors[1], c.colors[2], c.colors[3]]), u_colorsCount: 4,
      u_count: 10, u_size: 0.95, ...(noise ? { u_noiseTexture: noise } : {}),
    }),
  },
  ribbon: {
    fragment: simplexNoiseFragmentShader, frame: 2000, speed: 1.5,
    uniforms: (c) => ({
      ...sizing(defaultPatternSizing, { scale: 1.6 }),
      u_colors: list([c.back, c.colors[0], c.colors[1], c.colors[2], c.colors[3]]), u_colorsCount: 5, u_stepsPerColor: 2, u_softness: 1,
    }),
  },
  smoke: {
    noise: true,
    fragment: smokeRingFragmentShader, frame: 3000, speed: 4,
    uniforms: (c, noise) => ({
      ...sizing(OBJECT),
      u_colorBack: rgba(c.back), u_colors: list([c.colors[0], c.colors[1], c.colors[3]]), u_colorsCount: 3,
      u_noiseScale: 2, u_thickness: 0.7, u_radius: 0.35, u_innerShape: 0.8, u_noiseIterations: 6, ...(noise ? { u_noiseTexture: noise } : {}),
    }),
  },
  halo: {
    fragment: staticRadialGradientFragmentShader, frame: 0, speed: 1,
    // This shader has no time input: the bright focus circles the centre (30 degrees a second) and breathes in and out.
    drive: (t) => ({ u_focalAngle: 35 + t * 30, u_focalDistance: 0.6 + 0.25 * Math.sin(t * 0.9) }),
    uniforms: (c) => ({
      ...sizing(OBJECT),
      u_colorBack: rgba(c.back), u_colors: list([c.colors[0], c.colors[1], c.colors[2]]), u_colorsCount: 3,
      u_radius: 0.9, u_focalDistance: 0.6, u_focalAngle: 35, u_falloff: 0.3, u_mixing: 0.6, u_distortion: 0.08, u_distortionShift: 0.2, u_distortionFreq: 6,
      u_grainMixer: 0, u_grainOverlay: 0,
    }),
  },
};

/** The noise picture some shaders sample, decoded once. */
let noisePromise: Promise<HTMLImageElement> | undefined;
/** The decoded image can be reused when movement starts after a still. */
let noiseImage: HTMLImageElement | undefined;
/** Resolves the shared noise picture, ready to be uploaded as a texture. */
function noiseTexture(): Promise<HTMLImageElement> {
  noisePromise ??= import("./paper-noise.on-demand").then(({ loadPaperNoise }) => loadPaperNoise()).then((image) => {
    noiseImage = image;
    return image;
  }).catch((error: unknown) => {
    noisePromise = undefined;
    throw error;
  });
  return noisePromise;
}

/** A mounted shader in an off-screen box, with the way to take it down. */
interface Mounted { mount: ShaderMount; host: HTMLElement; ready: Promise<boolean>; dispose(): void }

/**
 * Mounts `scene` for `theme` in a box of `cssWidth` by `cssHeight` that nobody sees. The shader draws when its canvas has been laid out, so `ready`
 * resolves after the first layout pass (and `false` after a second and a half, which is what a hidden page gives).
 */
function mountScene(scene: Scene, theme: Theme, noise: HTMLImageElement | undefined, cssWidth: number, cssHeight: number, maxPixels: number): Mounted | undefined {
  const host = document.createElement("div");
  host.setAttribute("aria-hidden", "true");
  host.style.cssText = `position:fixed;left:-100000px;top:0;width:${cssWidth}px;height:${cssHeight}px;pointer-events:none;contain:strict`;
  document.body.append(host);
  let mount: ShaderMount;
  try {
    mount = new ShaderMount(host, scene.fragment, scene.uniforms(paperColours(theme), noise), { alpha: false, preserveDrawingBuffer: true, powerPreference: "low-power" }, 0, scene.frame, 1, maxPixels);
  } catch {
    host.remove();
    return undefined;
  }
  const { promise: ready, resolve } = Promise.withResolvers<boolean>();
  const timer = setTimeout(() => finish(false), 1500);
  // The mount's observer runs first, so the first frame exists by the time ours runs.
  const observer = new ResizeObserver(() => finish(true));
  observer.observe(mount.canvasElement);
  /** Retiring the mount also retires its pending first-frame wait. */
  function finish(drawn: boolean): void {
    clearTimeout(timer);
    observer.disconnect();
    resolve(drawn);
  }
  return { mount, host, ready, dispose() { finish(false); mount.dispose(); host.remove(); } };
}

/** Copies the mount's canvas into `target`, which takes the mount's pixel size. */
function copyInto(target: HTMLCanvasElement, from: HTMLCanvasElement): boolean {
  if (target.width !== from.width || target.height !== from.height) { target.width = from.width; target.height = from.height; }
  const ctx = target.getContext("2d");
  if (!ctx) return false;
  ctx.drawImage(from, 0, 0);
  return true;
}

/** The driver the backdrop host and the picker use. */
export const paperDriver: PaperDriver = {
  async still(theme, id, target, cssWidth, cssHeight, maxPixels) {
    const scene = SCENES[id as PaperId];
    if (!scene) return false;
    const noise = scene.noise ? await noiseTexture().catch(() => undefined) : undefined;
    if (scene.noise && !noise) return false;
    const mounted = mountScene(scene, theme, noise, cssWidth, cssHeight, maxPixels);
    if (!mounted) return false;
    try {
      if (!(await mounted.ready)) return false;
      mounted.mount.setFrame(scene.frame);
      return copyInto(target, mounted.mount.canvasElement);
    } finally {
      mounted.dispose();
    }
  },
  start(theme, id, target, cssWidth, cssHeight, maxPixels) {
    const scene = SCENES[id as PaperId];
    if (!scene || (scene.noise && !noiseImage)) return undefined;
    const mounted = mountScene(scene, theme, scene.noise ? noiseImage : undefined, cssWidth, cssHeight, maxPixels);
    if (!mounted) return undefined;
    let timer = 0;
    let frames = 0;
    const begin = performance.now();
    const interval = 1000 / MAX_BACKDROP_FPS;
    const tick = (): void => {
      const started = performance.now();
      if (mounted.mount.canvasElement.width > 0) {
        const elapsed = started - begin;
        if (scene.drive) mounted.mount.setUniforms(scene.drive(elapsed / 1000));
        else mounted.mount.setFrame(scene.frame + elapsed * scene.speed);
        if (copyInto(target, mounted.mount.canvasElement)) frames += 1;
      }
      timer = window.setTimeout(tick, Math.max(0, interval - (performance.now() - started)));
    };
    timer = window.setTimeout(tick, 0);
    return {
      stop() { clearTimeout(timer); mounted.dispose(); },
      frames: () => frames,
    };
  },
};
