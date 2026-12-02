// SPDX-License-Identifier: AGPL-3.0-only
/** Draws a true shader thumbnail only after the theme gallery becomes visible. */
import { isPaperPreset } from "../../../../../packages/ui/src/backdrop-presets";
import { renderShaderToCanvas } from "../../../../../packages/ui/src/shader-backdrop";
import type { Theme } from "../../../../../packages/ui/src/themes";
import { loadPaperDriver } from "./backdrop-services";

/** Uses the same shader as the full-size backdrop and releases its context after the still. */
export async function drawBackdropTile(theme: Theme, id: string, target: HTMLCanvasElement): Promise<boolean> {
  if (isPaperPreset(id)) return (await loadPaperDriver()).still(theme, id, target, 1440, 900, 24_000);
  return (id === "mesh" || id === "silk") && renderShaderToCanvas(theme, id, target, 160, 100);
}
