// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Keeps WebKit's native caret animator asleep while the terminal's input has focus.
 *
 * The terminal host is editable and its transparent textarea takes the typing. WebKit then keeps a collapsed document selection range in the
 * host, which is a caret, and animates it: J1730 measured 6.5% of one core and 0.5 renderer wakes per second in a focused Safari, against
 * 0.1% when that range was cleared, with typing unchanged (#727). The visible caret is the terminal's own cursor layer, so the native one is
 * never seen.
 *
 * This clears only a COLLAPSED range that sits in the host while the textarea is the focused element and no composition is running. It never
 * touches:
 *  - a selection that has length: that is text the person chose, and the clipboard and screen readers read it;
 *  - the textarea's own focus, value and attributes, which is what VoiceOver and the on-screen keyboard follow;
 *  - an input method, dead key or dictation in progress: from `compositionstart` to `compositionend` the range belongs to it.
 *
 * Nothing runs at rest: the check is driven by `selectionchange`, which fires only when the selection moves, and it ends by removing the
 * range, so the event it causes finds nothing to do.
 */

/** Whether `range` is a caret in `host`: collapsed, and inside it (or on it). */
function isCaretInHost(selection: Selection, host: HTMLElement): boolean {
  if (selection.rangeCount === 0 || !selection.isCollapsed) return false;
  const anchor = selection.anchorNode;
  return anchor !== null && (anchor === host || host.contains(anchor));
}

/**
 * Starts watching `host`; returns the way to stop. `doc` is the document the host lives in (a parameter so a test can hand in its own).
 */
export function keepHostFreeOfCaretRange(host: HTMLElement, doc: Document = host.ownerDocument): () => void {
  let composing = false;
  const clear = (): void => {
    if (composing) return;
    const input = host.querySelector("textarea");
    if (!input || doc.activeElement !== input) return;
    const selection = doc.getSelection();
    if (selection && isCaretInHost(selection, host)) selection.removeAllRanges();
  };
  const begin = (): void => { composing = true; };
  const end = (): void => { composing = false; clear(); };
  host.addEventListener("compositionstart", begin, true);
  host.addEventListener("compositionend", end, true);
  host.addEventListener("focusin", clear);
  doc.addEventListener("selectionchange", clear, { passive: true });
  return () => {
    host.removeEventListener("compositionstart", begin, true);
    host.removeEventListener("compositionend", end, true);
    host.removeEventListener("focusin", clear);
    doc.removeEventListener("selectionchange", clear);
  };
}
