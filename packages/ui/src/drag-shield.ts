// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The drag shield: while something is dragged, one clear sheet over the page takes every pointer. Nothing under it hovers,
 * presses or changes the cursor, and the sheet shows the drag's own cursor.
 *
 * It replaces rules of the kind `:root[data-dragging] * { cursor: … }`: such a rule restyles every element of the page
 * when a drag starts and again when it ends, which alone missed several frames (#691, D427). The sheet is one element, so
 * the start and the end of a drag cost the same however much is on screen.
 *
 * A drag that needs to know what is under the pointer measures it when the drag starts; the sheet hides it from
 * `elementFromPoint`.
 */

/**
 * Raises the shield inside `parent` (the page by default) with a CSS cursor; the returned call takes it down.
 * Meanwhile the root carries `data-shield`, for surfaces that are cheaper while they change size (`shell.css`).
 */
export function raiseDragShield(cursor: string, parent: HTMLElement = document.body): () => void {
  const shield = document.createElement("div");
  shield.className = "ui-drag-shield";
  shield.setAttribute("aria-hidden", "true");
  shield.style.cursor = cursor;
  parent.append(shield);
  document.documentElement.dataset.shield = cursor;
  return () => {
    if (!shield.isConnected) return;
    shield.remove();
    // A second drag may have raised its own: the mark goes with the last one.
    if (!document.querySelector(".ui-drag-shield")) delete document.documentElement.dataset.shield;
  };
}
