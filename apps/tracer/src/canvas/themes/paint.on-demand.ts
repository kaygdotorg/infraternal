// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Draws the image part of a theme's look: its background (a gradient of the colour scheme, a solid colour, or the person's own) and its grain (D322, D341, #323).
 *
 * On demand (the name says so for the transfer gate, D188): it holds the colour maths and the noise-tile maker, which the first paint does not need. `apply.ts`
 * sets everything that is cheap and sure at once (tint, blur, the background mode) and calls this when the look has an image; the image then arrives a moment later
 * with the backdrop's own fade, the way the mesh image always has. After the first call the module is held, so a slider drag paints in the same frame.
 */
import type { CoreScreen } from "../../core-screen";
import { glassTint, THEMES } from "../../../../../packages/ui/src/themes";
import { createShaderBackdropHost } from "../../../../../packages/ui/src/shader-backdrop";
import { backgroundCss } from "./gradients";
import { gradientGlass } from "./gradient-glass";
import { GLASS_ROLE_VARS, hexToRgb } from "../../../../../packages/ui/src/glass-rules.on-demand";
import { grainImage } from "./grain";
import type { AppearanceTheme } from "./model";

/** The shell upgrades a CSS gradient to a still shader through the same paint entry. */
export const mountShaderLayer = (stage: HTMLElement) => createShaderBackdropHost(stage);

/** Puts the background image and the grain tile of `theme` on the page. */
export function paintLook(core: CoreScreen, theme: AppearanceTheme): void {
  const root = document.documentElement;
  const scheme = THEMES[theme.colors] ?? THEMES.mocha!;
  const glass = gradientGlass(scheme, theme.background, theme.tint);
  root.toggleAttribute("data-look-gradient", glass !== undefined);
  if (glass) {
    root.style.setProperty("--gradient-window-tint", String(glass.window.alpha));
    root.style.setProperty("--gradient-overlay", `rgb(${hexToRgb(glassTint(scheme)).join(" ")} / ${glass.overlay.alpha})`);
    for (const role of Object.keys(GLASS_ROLE_VARS)) {
      root.style.setProperty(`--gradient-window-${role}`, glass.window.colours[role]!);
      root.style.setProperty(`--gradient-overlay-${role}`, glass.overlay.colours[role]!);
    }
  }
  core.setBackdrop(backgroundCss(theme.background, theme.custom, scheme, theme.customSolid), glass?.palette);
  root.style.setProperty("--look-grain-url", grainImage(theme.grain));
}
