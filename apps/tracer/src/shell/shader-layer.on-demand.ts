// SPDX-License-Identifier: AGPL-3.0-only
/** Draws a selected background in the signed-in shell. */
import { THEMES } from "../../../../packages/ui/src/themes";
import { createShaderBackdropHost } from "../../../../packages/ui/src/shader-backdrop";
import { acquirePageMotion, loadPaperDriver } from "../canvas/themes/backdrop-services";
import { isShaderBackground, PICTURE_ID } from "../canvas/themes/backgrounds";
import { backgroundCss } from "../canvas/themes/gradients";
import { bindPictureLook, pictureGlass } from "../canvas/themes/gradient-glass";
import type { AppearanceTheme } from "../canvas/themes/model";
import { loadedPictureRange, loadSelectedPicture, onPicturesChange, pictureCss, pictureFit, picturesEnabled } from "../canvas/themes/pictures";

/** The shell paints the chosen background through the existing colour solver and shared backdrop host. */
export function mountShaderLayer(stage: HTMLElement, refreshLook: (theme: AppearanceTheme) => void) {
  const { motion, release } = acquirePageMotion();
  const layer = createShaderBackdropHost(stage, { motion, paper: loadPaperDriver });
  const offPictureLook = bindPictureLook((theme, tint) => picturesEnabled()
    ? pictureGlass(theme, tint, loadedPictureRange(), pictureFit() === "fit") : undefined);
  let selected: AppearanceTheme | undefined;
  let revision = 0;
  /** Repaints on a selection change and discards a picture load if the newest choice differs. */
  const paint = () => {
    const theme = selected;
    if (!theme) return;
    const requested = ++revision;
    const scheme = THEMES[theme.colors] ?? THEMES.ink!;
    const { background } = theme;
    if (background === PICTURE_ID) {
      layer.set(scheme, undefined);
      delete stage.dataset.shaderBg;
      if (picturesEnabled()) void loadSelectedPicture().then((picture) => {
        if (!picture || requested !== revision) return;
        layer.set(scheme, { css: pictureCss(picture.url, pictureFit(), scheme.bg) });
        stage.dataset.shaderBg = background;
      });
    } else if (background === "solid") {
      layer.set(scheme, undefined);
      delete stage.dataset.shaderBg;
    } else {
      layer.set(scheme, {
        css: backgroundCss(background, theme.custom, scheme, theme.customSolid),
        ...(isShaderBackground(background) ? { kind: background } : {}),
      });
      stage.dataset.shaderBg = background;
    }
  };
  const offPictures = onPicturesChange(() => {
    if (selected?.background !== PICTURE_ID) return;
    refreshLook(selected);
    paint();
  });
  return {
    set(theme: AppearanceTheme) { selected = theme; paint(); },
    dispose() { ++revision; offPictures(); offPictureLook(); layer.dispose(); release(); delete stage.dataset.shaderBg; },
  };
}
