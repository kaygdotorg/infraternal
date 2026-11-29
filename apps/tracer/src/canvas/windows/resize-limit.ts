// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How wide a hand resize may make a window, shared by the column and row-group resize hosts (D195, #615).
 *
 * D195: any window resizes between the minimum and the widest option of Settings → Window Sizes (D191). On a desktop that
 * is the whole limit: the canvas pans, so a card may grow past the visible edge. On a phone (`Metrics.narrow`) a card is
 * capped by the screen as well, by the space on the dragged side, so the opposite edge stays put and the dragged edge
 * stops at the screen edge instead of running offscreen.
 */
import type { ResizeEdge } from "../../../../../packages/ui/src/window-resize";
import type { Ctx } from "../context";
import { maxColumnWidth } from "../window-sizes";

/**
 * The largest width, in screen pixels, a resize from `edge` may give the card `root`, which is `width` screen pixels wide
 * now; `z` is the camera zoom. On a phone it is never less than `width`, so a card already at the screen edge can still be
 * dragged inward.
 * Reads layout only on a phone, and only here at gesture start, never in a resize frame.
 */
export function resizeMaxWidth(cx: Ctx, root: HTMLElement, width: number, edge: ResizeEdge, z: number): number {
  const viewportWidth = cx.viewport.clientWidth;
  // Desktop: exactly the limit before the phone clamp (0436f8dd9), D195's widest Window Sizes option.
  if (!cx.state.metrics.narrow) return maxColumnWidth(viewportWidth) * z;
  const widest = Math.min(maxColumnWidth(viewportWidth), viewportWidth) * z;
  const screenLeft = root.getBoundingClientRect().left - cx.viewport.getBoundingClientRect().left;
  const available = edge.includes("e") ? viewportWidth - screenLeft : edge.includes("w") ? screenLeft + width : widest;
  return Math.max(width, Math.min(widest, available));
}
