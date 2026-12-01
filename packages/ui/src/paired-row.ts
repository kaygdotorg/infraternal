// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Fits a label and value on one line inside a grouped card when they fit. A value that needs more room moves below the label,
 * aligned to its leading edge. This keeps paired facts compact without cutting a value or breaking its words.
 */

/** Watches the paired rows in `root` and marks only the pairs whose natural text widths need a second line. */
export function fitPairedRows(root: HTMLElement): () => void {
  const selector = ".ui-row-paired";
  const observed = new WeakSet<HTMLElement>();
  const fit = (): void => {
    if (!root.isConnected) return;
    for (const pair of root.querySelectorAll<HTMLElement>(selector)) {
      const label = pair.querySelector<HTMLElement>(":scope > .ui-row-pair-label");
      const value = pair.querySelector<HTMLElement>(":scope > .ui-row-pair-value");
      if (!label || !value || pair.clientWidth === 0) continue;
      const wasStacked = pair.hasAttribute("data-stacked");
      pair.removeAttribute("data-stacked");
      const gap = Number.parseFloat(getComputedStyle(pair).columnGap) || 0;
      const needsStack = label.scrollWidth + gap + value.scrollWidth > pair.clientWidth + 1;
      pair.toggleAttribute("data-stacked", needsStack);
      if (needsStack !== wasStacked) resize.observe(pair);
    }
  };
  const resize = new ResizeObserver(fit);
  const observePairs = (): void => {
    resize.observe(root);
    for (const pair of root.querySelectorAll<HTMLElement>(selector)) {
      if (observed.has(pair)) continue;
      observed.add(pair);
      resize.observe(pair);
    }
  };
  const mutation = new MutationObserver(() => { observePairs(); fit(); });
  observePairs();
  mutation.observe(root, { childList: true, subtree: true });
  fit();
  void document.fonts?.ready.then(fit);
  return () => { mutation.disconnect(); resize.disconnect(); };
}
