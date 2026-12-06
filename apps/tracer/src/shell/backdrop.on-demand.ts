// SPDX-License-Identifier: AGPL-3.0-only
/** Follows the account's background below the signed-in shell. */
import { onDemand } from "../on-demand";
import type { CoreScreen } from "../core-screen";
import { applyLook } from "../canvas/themes/apply";
import { themeStore } from "../canvas/themes/controller";
import type { mountShaderLayer } from "./shader-layer.on-demand";

/** Follows the selected theme until this shell is disposed. */
export function mountShellBackdrop(core: CoreScreen): () => void {
  const store = themeStore();
  if (!store) return () => undefined;
  let layer: ReturnType<typeof mountShaderLayer> | undefined;
  let loading = false;
  let disposed = false;
  let current = "";
  /** Tint, blur and font changes do not redraw the background. */
  const update = (): void => {
    const selected = store.selected();
    const { colors, background, custom, customSolid } = selected;
    const key = [colors, background, background === "custom" ? [custom.angle, ...custom.stops].join() : "",
      background === "solid-custom" ? customSolid : ""].join("|");
    if (key === current) return;
    current = key;
    if (layer) layer.set(selected);
    else if (!loading && background !== "solid") {
      loading = true;
      void onDemand(() => import("./shader-layer.on-demand")).then(({ mountShaderLayer }) => {
        const next = store.selected();
        if (disposed || next.background === "solid") return;
        layer = mountShaderLayer(core.stage, (theme) => applyLook(core, theme));
        layer.set(next);
      }, () => undefined).finally(() => { loading = false; });
    }
  };
  const off = store.onChange(update);
  update();
  return () => {
    disposed = true;
    off();
    layer?.dispose();
  };
}
