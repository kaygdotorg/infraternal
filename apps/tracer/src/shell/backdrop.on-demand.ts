// SPDX-License-Identifier: AGPL-3.0-only
/** Mounts the product's still Mesh and Silk backgrounds beneath the shell. */
import { THEMES } from "../../../../packages/ui/src/themes";
import { onDemand } from "../on-demand";
import { isShaderBackground } from "../canvas/themes/backgrounds";
import { themeStore } from "../canvas/themes/controller";
import type { ShaderBackdropHost } from "../../../../packages/ui/src/shader-backdrop";

/** Follows the selected theme until this shell is disposed. */
export function mountShellBackdrop(stage: HTMLElement): () => void {
  const store = themeStore();
  if (!store) return () => undefined;
  let layer: ShaderBackdropHost | undefined;
  let loading = false;
  let disposed = false;
  let currentBackground = "";
  let currentColors = "";
  /** Keep the shared CSS paint visible until the still image has a host. */
  const paint = (): void => {
    if (!layer) return;
    const kind = isShaderBackground(currentBackground) ? currentBackground : undefined;
    layer.set(THEMES[currentColors] ?? THEMES.ink!, kind);
    if (kind) stage.dataset.shaderBg = kind;
    else delete stage.dataset.shaderBg;
  };
  /** Tint, blur and font changes alone do not redraw the background. */
  const update = (): void => {
    const { colors, background } = store.selected();
    if (colors === currentColors && background === currentBackground) return;
    currentColors = colors;
    currentBackground = background;
    if (layer) paint();
    else if (!loading && isShaderBackground(background)) {
      loading = true;
      void onDemand(() => import("../canvas/themes/paint.on-demand")).then(({ mountShaderLayer }) => {
        if (disposed || !isShaderBackground(currentBackground)) return;
        layer = mountShaderLayer(stage);
        paint();
      }, () => undefined).finally(() => { loading = false; });
    }
  };
  const off = store.onChange(update);
  update();
  return () => {
    disposed = true;
    off();
    layer?.dispose();
    delete stage.dataset.shaderBg;
  };
}
