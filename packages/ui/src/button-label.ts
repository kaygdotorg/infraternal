// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shared button kinds' label (`.ui-button[data-button]`, styles.css).
 *
 * A shared button centres its label on the label's capitals, not on its line box, so the words sit on the same line
 * as the icon beside them and on the button's own centre. That trim (`text-box: trim-both cap alphabetic`) can only
 * reach the words when they are in their own `<span>`: words written straight into the button are an anonymous flex
 * item that no rule can trim, and they sat about 0.8 px above the centre at 13 px, beside a spanned label that did
 * not (#580, 2026-12-10). Use these two helpers instead of `button.textContent = …` for every shared button.
 *
 * - {@link setButtonLabel} writes or rewrites the words of an existing button and keeps its icon.
 * - {@link createButton} makes a plain-verb shared button of one kind.
 */

/** The two shared button kinds: the filled main action, and the quiet (outlined inside a pair) other action. */
export type ButtonKind = "primary" | "secondary";

/**
 * Writes `text` as `button`'s label, in the label's own `<span>`. A button that already has a label span keeps it (and
 * any icon before it), so this is also how a label changes later ("Remove" to "Removing…").
 */
export function setButtonLabel(button: HTMLElement, text: string): void {
  let label = button.querySelector<HTMLSpanElement>(":scope > span");
  if (!label) {
    // Words written straight into the button are dropped: they would sit beside the span as a second, untrimmed label.
    for (const node of [...button.childNodes]) if (node.nodeType === Node.TEXT_NODE) node.remove();
    label = document.createElement("span");
    button.append(label);
  }
  label.textContent = text;
}

/**
 * Makes a shared button of `kind` whose label is `text`, with an optional extra class for its place
 * (`createButton("Approve", "primary", "cl-node-button")`). It is a `type="button"`, so it never submits a form.
 */
export function createButton(text: string, kind: ButtonKind, className = ""): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.className = className ? `ui-button ${className}` : "ui-button";
  button.dataset.button = kind;
  setButtonLabel(button, text);
  return button;
}
