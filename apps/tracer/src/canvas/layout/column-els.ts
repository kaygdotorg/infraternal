/**
 * Helpers for reading and sizing a view's column elements. A column has two widths: the saved one (`data-w`, which is what the
 * layout stores) and the drawn one (`--w`, which a device may raise to a floor or lower to a ceiling). Keep them apart: only
 * the saved width is ever written back to the model.
 */
import { drawnWidth, type Metrics } from "./geometry";

/** The column elements of a view, in order: plain columns and group wrappers' columns (D212). No DOM setup at load time. */
export function columnEls(colsEl: HTMLElement): HTMLElement[] {
  return [...colsEl.querySelectorAll<HTMLElement>(":scope > .cl-col, :scope > .cl-group > .cl-col")];
}

/**
 * Gives a column its saved width and the width it is drawn at (D309). `data-w` is the saved width: it is what is read back
 * into the model and saved as the column's weight. `--w` is what the stylesheet draws, which on a touch screen is never
 * below the readable minimum. Always set both together, so a device that draws wider never saves what it drew.
 */
export function setColumnWidth(colEl: HTMLElement, w: number, m: Pick<Metrics, "minW" | "maxW">): void {
  colEl.dataset.w = String(w);
  colEl.style.setProperty("--w", `${drawnWidth(w, m)}px`);
}

/** The width a column is drawn at: the width it was given (`data-w`) unless a floor raised it or the ceiling lowered it (`--w`). */
export function drawnWidthOf(colEl: HTMLElement): number {
  return parseFloat(colEl.style.getPropertyValue("--w")) || Number(colEl.dataset.w) || 0;
}

/**
 * Pushes a split-pair identifier onto a column's space-separated split stack (`data-half` / `ColumnModel.half`).
 * Nested right splits push onto the stack so closing the inner half pops back to the outer pair, letting the outer
 * partner reclaim its full width when the second half later closes (#641).
 */
export function pushHalf(stack: string | undefined, pair: string): string {
  return stack ? `${stack} ${pair}` : pair;
}

/**
 * Returns the innermost (most recent) split-pair identifier from a column's split stack, or `undefined` when the
 * column is not part of a split pair.
 */
export function topHalf(stack: string | undefined): string | undefined {
  if (!stack) return undefined;
  const trimmed = stack.trim();
  if (!trimmed) return undefined;
  const at = trimmed.lastIndexOf(" ");
  return at < 0 ? trimmed : trimmed.slice(at + 1);
}

/**
 * Pops the innermost split-pair identifier from a column's split stack once its partner has merged back into it,
 * returning the remaining outer stack or `undefined` when the column is back at its unsplit level.
 */
export function popHalf(stack: string | undefined): string | undefined {
  if (!stack) return undefined;
  const trimmed = stack.trim();
  const at = trimmed.lastIndexOf(" ");
  return at < 0 ? undefined : trimmed.slice(0, at);
}

/**
 * Keeps only split-pair identifiers that still appear on at least two columns in the view. Called when reconciling
 * server snapshots so surviving split pairs keep their runtime pairing across syncs while orphaned tags are dropped.
 */
export function pruneHalf(stack: string | undefined, livePairs: ReadonlySet<string>): string | undefined {
  if (!stack) return undefined;
  const kept = stack.trim().split(/\s+/).filter((id) => id && livePairs.has(id));
  return kept.length ? kept.join(" ") : undefined;
}
