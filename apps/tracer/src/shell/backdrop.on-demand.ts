// SPDX-License-Identifier: AGPL-3.0-only
/** Mounts the product's still Mesh and Silk backgrounds beneath the shell. */
import { createShaderBackdropHost } from "../../../../packages/ui/src/shader-backdrop";
import { THEMES } from "../../../../packages/ui/src/themes";
import { isShaderBackground } from "../canvas/themes/backgrounds";
import { themeStore } from "../canvas/themes/controller";

/** Follows the selected theme until this shell is disposed. */
export function mountShellBackdrop(stage: HTMLElement): () => void {
  const store = themeStore();
  if (!store) return () => undefined;
  const layer = createShaderBackdropHost(stage);
  let currentBackground = "";
  let currentColors = "";
  /** Tint, blur and font changes alone do not redraw the background. */
  const update = (): void => {
    const { colors, background } = store.selected();
    if (colors === currentColors && background === currentBackground) return;
    currentColors = colors;
    currentBackground = background;
    const kind = isShaderBackground(background) ? background : undefined;
    if (kind) stage.dataset.shaderBg = kind;
    else delete stage.dataset.shaderBg;
    layer.set(THEMES[colors] ?? THEMES.ink!, kind);
  };
  const off = store.onChange(update);
  update();
  return () => {
    off();
    layer.dispose();
    delete stage.dataset.shaderBg;
  };
}
