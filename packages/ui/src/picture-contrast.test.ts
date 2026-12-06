// SPDX-License-Identifier: AGPL-3.0-only
/**
 * D365 over a Picture background (J1636, D432): every text role of every window and card stays at 4.5:1 over five synthetic pictures
 * (white, black, busy photo-like, saturated red, fine checkerboard), in the three materials (Solid, Tinted, Frosted), in Ink and Paper.
 * The range comes from `rangeOfPixels` over every pixel of a stored-size picture, so a blur of 0 (the worst case) is what is held.
 */
import { expect, test } from "bun:test";
import { glassFills, glassRoles } from "./glass-rules.on-demand";
import { hexToRgb, worstRatio, type BackdropRange } from "./glass-contrast";
import { glassTint, THEMES } from "./themes";
import { rolesOf } from "./theme-audit";
import { isTerminalRole, pictureGlass } from "../../../apps/tracer/src/canvas/themes/gradient-glass";
import { LONG_EDGE, rangeOfPixels } from "../../../apps/tracer/src/canvas/themes/pictures";

/** The test pictures' width and height. */
const W = LONG_EDGE, H = 1440;

/** A picture as RGBA bytes, from a function of the pixel. */
const make = (pixel: (x: number, y: number, i: number) => [number, number, number]): Uint8ClampedArray => {
  const data = new Uint8ClampedArray(W * H * 4);
  for (let y = 0, i = 0; y < H; y++) for (let x = 0; x < W; x++, i += 4) { const [r, g, b] = pixel(x, y, i); data[i] = r; data[i + 1] = g; data[i + 2] = b; data[i + 3] = 255; }
  return data;
};
/** A repeatable pseudo-random byte for pixel `i`, so the busy picture is the same on every run. */
const noise = (i: number): number => { let h = (i ^ 0x9e3779b9) >>> 0; h = Math.imul(h ^ (h >>> 16), 0x85ebca6b); h = Math.imul(h ^ (h >>> 13), 0xc2b2ae35); return ((h ^ (h >>> 16)) >>> 0) & 255; };

/** The test pictures, as raw pixels, by name. */
const PICTURES: Record<string, Uint8ClampedArray> = {
  white: make(() => [255, 255, 255]),
  black: make(() => [0, 0, 0]),
  // Sky, ground and a sun, grain over all of it, a few specks of pure white and black: what a busy photograph does.
  busy: make((x, y, i) => {
    const sky = y < H * 0.55, n = (noise(i) - 128) * 0.35, sun = (x - 1400) ** 2 + (y - 300) ** 2 < 90 ** 2;
    const base: [number, number, number] = sun ? [255, 244, 210] : sky ? [70 + y * 0.12, 120 + y * 0.1, 200 - y * 0.05] : [60 + (x % 97), 90 + (y % 53), 40];
    const speck = noise(i + 7) > 253 ? 255 : noise(i + 11) > 253 ? 0 : undefined;
    return speck !== undefined ? [speck, speck, speck] : [base[0] + n, base[1] + n, base[2] + n];
  }),
  red: make(() => [255, 0, 0]),
  checkerboard: make((x, y) => (((x >> 2) + (y >> 2)) & 1 ? [255, 255, 255] : [0, 0, 0])),
};

test("the range covers every pixel, so a checkerboard shows black and white", () => {
  expect(rangeOfPixels(PICTURES.checkerboard!)).toEqual({ dark: [0, 0, 0], light: [255, 255, 255] });
  expect(rangeOfPixels(PICTURES.red!)).toEqual({ dark: [255, 0, 0], light: [255, 0, 0] });
});

test("text keeps 4.5:1 in every role over each picture, in every material, scheme and fit", () => {
  const failures: string[] = [];
  const report: string[] = [];
  for (const scheme of ["ink", "paper"]) {
    const theme = THEMES[scheme]!;
    for (const [name, data] of Object.entries(PICTURES)) {
      const range: BackdropRange = rangeOfPixels(data);
      for (const [material, tint] of [["solid", 100], ["tinted", 75], ["frosted", 50]] as const) {
        for (const fit of [false, true]) {
          const glass = pictureGlass(theme, tint, range, fit);
          // Solid is opaque: the roles sit on the scheme's own surface, which the scheme audit already covers.
          if (!glass) { if (material !== "solid") failures.push(`${scheme} ${name} ${material}: no glass`); continue; }
          let worst = Infinity;
          for (const { role, need } of [...rolesOf(theme), { role: "secondary", need: 4.5 }]) {
            const colour = glass.window.colours[role]!;
            const ratio = worstRatio(colour, hexToRgb(theme.bg), glass.window.alpha, glass.range, isTerminalRole(role) ? [] : glassFills(theme));
            worst = Math.min(worst, ratio);
            if (ratio < Math.max(need, 4.5) - 1e-9) failures.push(`${scheme} ${name} ${material} fit=${fit}: window ${role} ${ratio.toFixed(3)} < 4.5`);
          }
          let card = Infinity;
          for (const { role } of glassRoles(theme)) {
            const ratio = worstRatio(glass.overlay.colours[role]!, hexToRgb(glassTint(theme)), glass.overlay.alpha, glass.range, glassFills(theme));
            card = Math.min(card, ratio);
            if (ratio < 4.5 - 1e-9) failures.push(`${scheme} ${name} ${material} fit=${fit}: card ${role} ${ratio.toFixed(3)} < 4.5`);
          }
          if (!fit) report.push(`${scheme} | ${name} | ${material} | window ${worst.toFixed(2)} | card ${card.toFixed(2)} | alpha ${Math.round(glass.window.alpha * 100)}%`);
        }
      }
    }
  }
  console.log(`Picture contrast (worst role)\n${report.join("\n")}`);
  expect(failures).toEqual([]);
}, 120_000);
