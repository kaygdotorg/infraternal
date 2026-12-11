// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The toolbar capsule: related icon buttons in one pill, for the actions of the thing a window shows (restart a
 * container, open its logs, edit a secret). It uses the same pill and button classes as the window header's actions
 * (`window-card.ts`), so an item's actions and the window's own look and behave the same.
 *
 * Every button is an icon with the shared warm tooltip and the same text as its accessible name; a capsule never holds
 * a text button (TASTE "Icons over text for actions").
 */

/** One icon button. `icon` is inner SVG markup on the shared 24 px grid. */
export interface CapsuleAction {
  id: string;
  label: string;
  icon: string;
  /** A toggle that is on now. Leave unset for a plain button. */
  pressed?: boolean;
  /** Drawn in the danger colour. */
  danger?: boolean;
  /**
   * Shown but not pressable now (an Unlock while its passkey prompt is open). Other places that list the window's actions
   * may still offer it, so `run` must ignore a press it cannot take.
   */
  disabled?: boolean;
  run(button: HTMLButtonElement, source: "pointer" | "keyboard"): void;
}

/** A built capsule. */
export interface ToolbarCapsule {
  readonly root: HTMLElement;
  /** Replaces the buttons; an empty list hides the capsule. */
  set(actions: readonly CapsuleAction[]): void;
}

/** Builds a capsule; the caller mounts `root`. */
export function createToolbarCapsule(label: string, actions: readonly CapsuleAction[] = []): ToolbarCapsule {
  const root = document.createElement("div");
  root.className = "ui-window-actions ui-capsule";
  root.setAttribute("role", "group");
  root.setAttribute("aria-label", label);
  const set = (next: readonly CapsuleAction[]): void => {
    root.hidden = next.length === 0;
    // Said as an attribute: a `:has()` on the capsule re-evaluates its window's header on every change inside it.
    root.toggleAttribute("data-several", next.length > 1);
    root.replaceChildren(...next.map((action) => {
      const button = document.createElement("button");
      button.type = "button";
      button.className = "ui-window-action";
      button.dataset.action = action.id;
      if (action.danger) button.dataset.tone = "danger";
      if (action.pressed !== undefined) button.setAttribute("aria-pressed", String(action.pressed));
      if (action.disabled) button.disabled = true;
      button.setAttribute("aria-label", action.label);
      button.dataset.tip = action.label;
      button.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${action.icon}</svg>`;
      button.addEventListener("click", (event) => action.run(button, event.detail === 0 ? "keyboard" : "pointer"));
      return button;
    }));
  };
  set(actions);
  return { root, set };
}
