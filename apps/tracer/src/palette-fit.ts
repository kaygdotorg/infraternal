// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Decides which palette groups show each row's description under its name (#1092, TASTE "Option rows: name left,
 * description right, subtitle when narrow"). A row's name and description share one line when they fit. When one listed row
 * of a group does not fit at the palette's width, every listed row of that group stacks, so a list never mixes the two modes
 * and neither text is cut with an ellipsis.
 *
 * Speed matters here, because the palette opens on a key and filters on every key. Texts are measured on a canvas (no
 * layout) and each text once per font, the palette's width comes from a ResizeObserver, and the fonts and the row's fixed
 * parts are read from the first row on screen once, then again only after a resize or a font change. A paint asks for the
 * rows it lists, so the answer is always about the list as it is drawn.
 */

/** One row to place: its group, and the two texts that would share a line. */
export interface PaletteFitRow { readonly group: string; readonly label: string; readonly hint: string }

/**
 * Returns the groups that must stack. `room` is the width a row's name, gap and description share. `width` measures a text
 * in the name's or the description's font. A row with no description never needs to stack.
 */
export function stackedGroups(rows: Iterable<PaletteFitRow>, room: number, gap: number, width: (text: string, part: "label" | "hint") => number): Set<string> {
  const stacked = new Set<string>();
  if (!(room > 0)) return stacked;
  for (const row of rows) {
    if (!row.hint || stacked.has(row.group)) continue;
    // One pixel of slack, as the paired rows allow (packages/ui paired-row.ts): sub-pixel text widths must not flip a row.
    if (width(row.label, "label") + gap + width(row.hint, "hint") > room + 1) stacked.add(row.group);
  }
  return stacked;
}

/** The live fitter of one palette. */
export interface PaletteFit {
  /** Decides for the rows a paint lists, after they are in the list. Until the palette has a width, nothing stacks. */
  decide(rows: readonly PaletteFitRow[]): void;
  /** Whether the rows of `group` put their descriptions under their names, as last decided. */
  stacked(group: string): boolean;
  /** Reads the fonts again and decides again for the listed rows (a font preview changed the widths). */
  refit(): void;
  dispose(): void;
}

/** The fonts and the room of a row, read from a row on screen. */
interface Metrics { readonly room: number; readonly gap: number; readonly label: Font; readonly hint: Font }
/** A canvas font and the letter spacing the canvas does not apply itself. */
interface Font { readonly font: string; readonly spacing: number }

/**
 * Fits the rows of `results`, the palette's scrolling list. `changed` is called when a resize, a font load or `refit()`
 * changed the answer for the rows on screen, so the caller can mark them again.
 */
export function fitPalette(results: HTMLElement, changed: () => void): PaletteFit {
  let groups = new Set<string>();
  let rows: readonly PaletteFitRow[] = [];
  let contentWidth = 0;
  let metrics: Metrics | undefined;
  const widths = new Map<string, number>();
  const canvas = document.createElement("canvas").getContext("2d");
  const read = (): Metrics | undefined => {
    if (metrics || contentWidth <= 0) return metrics;
    const sample = results.querySelector<HTMLElement>(".result:not(.has-detail, .has-snippet)");
    const label = sample?.querySelector<HTMLElement>(":scope > .result-label");
    const hint = sample?.querySelector<HTMLElement>(":scope > .result-hint");
    const icon = sample?.querySelector<HTMLElement>(":scope > .result-icon");
    if (!sample || !label || !hint || !icon) return undefined;
    const row = getComputedStyle(sample);
    const gap = Number.parseFloat(row.columnGap) || 0;
    const font = (el: HTMLElement): Font => { const style = getComputedStyle(el); return { font: style.font, spacing: Number.parseFloat(style.letterSpacing) || 0 }; };
    // The name, the gap and the description share what is left of the row after its padding, its icon and the icon's gap.
    const room = contentWidth - (Number.parseFloat(row.paddingLeft) || 0) - (Number.parseFloat(row.paddingRight) || 0) - (Number.parseFloat(getComputedStyle(icon).width) || 0) - gap;
    metrics = { room, gap, label: font(label), hint: font(hint) };
    return metrics;
  };
  const width = (text: string, part: "label" | "hint"): number => {
    const font = metrics![part];
    const key = `${font.font}|${font.spacing}|${text}`;
    let known = widths.get(key);
    if (known === undefined && canvas) {
      canvas.font = font.font;
      known = canvas.measureText(text).width + font.spacing * [...text].length;
      widths.set(key, known);
    }
    return known ?? 0;
  };
  const decide = (next: readonly PaletteFitRow[]): boolean => {
    rows = next;
    const found = read();
    const answer = found && canvas ? stackedGroups(rows, found.room, found.gap, width) : new Set<string>();
    const same = answer.size === groups.size && [...answer].every((group) => groups.has(group));
    groups = answer;
    return !same;
  };
  /** Forgets what was read and decides again for the rows on screen. */
  const again = (): void => {
    metrics = undefined;
    widths.clear();
    if (decide(rows)) changed();
  };
  const resize = new ResizeObserver((records) => {
    const box = records.at(-1)?.contentBoxSize?.[0];
    contentWidth = box ? box.inlineSize : results.clientWidth;
    again();
  });
  resize.observe(results);
  document.fonts?.addEventListener("loadingdone", again);
  return {
    decide(next) { decide(next); },
    stacked: (group) => groups.has(group),
    refit: again,
    dispose() { resize.disconnect(); document.fonts?.removeEventListener("loadingdone", again); },
  };
}
