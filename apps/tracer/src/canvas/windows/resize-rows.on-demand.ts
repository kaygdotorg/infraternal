// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Resizing a window of a row group on its own (D212 amendment, D323; issue #304), on demand (D188). A window of a row group has its own
 * width and height. A drag changes only its size, and the windows in the same row stay one gap apart.
 *
 * The west edge holds the window's right edge by shifting the start of its row. It stops growing when
 * the first card reaches the view's left edge. The north edge keeps the window's bottom in place.
 */
import type { ResizeEdge, ResizeFrame, ResizeStart } from "../../../../../packages/ui/src/window-resize";
import { currentUiScale } from "../../../../../packages/ui/src/ui-scale";
import type { Ctx, WinRec } from "../context";
import type { WindowModel } from "../model/types";
import { setColumnWidth } from "../layout/column-els";
import { scrollerOf } from "../layout/columns";
import { resizeMaxWidth } from "./resize-limit";

/** Resizes a card in a row group. The dragged edge sets the D195 width limit. */
export function rowsResize(cx: Ctx, rec: WinRec): { begin(colEl: HTMLElement, edge: ResizeEdge): ResizeStart; apply(f: ResizeFrame): void } {
  const cam = cx.camera.cam;
  let first: WindowModel = rec.model;
  let inset = 0;
  let track: { el: HTMLElement; windows: WindowModel[] } | undefined;
  return {
    begin(colEl, edge) {
      const group = scrollerOf(colEl);
      if (rec.model.rowX === undefined) {
        // Spanning cells still share tracks. Keep their sizes when the resized card widens its track.
        const windows = [...colEl.querySelectorAll<HTMLElement>(":scope > .ui-window")].flatMap((card) => {
          const win = rec.owner.wins.get(card.dataset.windowId ?? "")?.model;
          if (!win) return [];
          win.w ??= card.offsetWidth;
          return [win];
        });
        track = { el: colEl, windows };
        first = rec.model;
      } else {
        track = undefined;
        const rowStart = group.querySelector<HTMLElement>(`:scope > .cl-col > .ui-window[data-row="${rec.model.row}"]`);
        first = rec.owner.wins.get(rowStart?.dataset.windowId ?? "")?.model ?? rec.model;
      }
      inset = first.rowInset ?? 0;
      const root = rec.card.root;
      const top = (parseFloat(root.style.marginTop) || 0) * cam.z;
      const width = root.offsetWidth * cam.z;
      const maxWidth = resizeMaxWidth(cx, root, width, edge, cam.z);
      return { width, height: root.offsetHeight * cam.z, top, minWidth: 300 * currentUiScale() * cam.z, minHeight: 160 * currentUiScale() * cam.z, maxWidth, areaHeight: (group.clientHeight - 28) * cam.z };
    },
    apply(f) {
      const root = rec.card.root;
      const room = inset + Math.round(f.shiftX / cam.z);
      rec.model.w = Math.round(f.width / cam.z) + Math.min(0, room);
      if (room > 0) first.rowInset = room; else delete first.rowInset;
      if (track) {
        const width = Math.max(rec.model.w, ...track.windows.map((win) => (win.w ?? 0) + (win.rowInset ?? 0)));
        setColumnWidth(track.el, width, cx.state.metrics);
        track.el.dataset.user = "1";
      }
      root.style.height = `${Math.round(f.height / cam.z)}px`;
      root.style.marginTop = f.top > 0 ? `${Math.round(f.top / cam.z)}px` : "";
      root.style.flex = "none";
      cx.view.geometry(rec.owner);
      cx.invalidate();
    },
  };
}
