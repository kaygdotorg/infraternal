// SPDX-License-Identifier: AGPL-3.0-only
/** Draws a selected background in the signed-in shell. */
import { THEMES } from "../../../../packages/ui/src/themes";
import { createShaderBackdropHost } from "../../../../packages/ui/src/shader-backdrop";
import { acquirePageMotion, loadPaperDriver } from "../canvas/themes/backdrop-services";
import { isShaderBackground } from "../canvas/themes/backgrounds";
import { backgroundCss } from "../canvas/themes/gradients";
import type { AppearanceTheme } from "../canvas/themes/model";

/** The shell paints the chosen background through the existing colour solver and shared backdrop host. */
export function mountShaderLayer(stage: HTMLElement) {
  const { motion, release } = acquirePageMotion();
  const layer = createShaderBackdropHost(stage, { motion, paper: loadPaperDriver });
  return {
    set(theme: AppearanceTheme) {
      const scheme = THEMES[theme.colors] ?? THEMES.ink!;
      const { background } = theme;
      if (background === "solid") {
        layer.set(scheme, undefined);
        delete stage.dataset.shaderBg;
        return;
      }
      layer.set(scheme, {
        css: backgroundCss(background, theme.custom, scheme, theme.customSolid),
        ...(isShaderBackground(background) ? { kind: background } : {}),
      });
      stage.dataset.shaderBg = background;
    },
    dispose() { layer.dispose(); release(); delete stage.dataset.shaderBg; },
  };
}
