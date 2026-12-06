// SPDX-License-Identifier: AGPL-3.0-only
/** An inset row card with an optional label shared by lists and Settings. */

/** The container and its row card, which takes the caller's existing rows. */
export interface InsetGroup {
  readonly root: HTMLElement;
  readonly card: HTMLElement;
}

/** Builds an inset group without deciding its row semantics. */
export function createInsetGroup(label?: string): InsetGroup {
  const root = document.createElement("div");
  root.className = "ui-grouped-section";
  const card = document.createElement("div");
  card.className = "ui-row-card";
  if (label) {
    const heading = document.createElement("div");
    heading.className = "ui-kv-group";
    heading.setAttribute("role", "presentation");
    heading.textContent = label;
    root.setAttribute("aria-label", label);
    root.append(heading);
  }
  root.setAttribute("role", "group");
  root.append(card);
  return { root, card };
}
