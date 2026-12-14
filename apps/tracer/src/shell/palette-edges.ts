// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The search palette's two edges (#691, D428): the input at the top and the key hints at the bottom no longer sit over a
 * ruled line that cuts a row in two. The results scroll under both, and the shared progressive edge (`attachEdge`)
 * blurs a row more the nearer it comes to them and not at all where the edge ends, so no line can be seen.
 *
 * The layout is done by the style sheet (the input and the hints are laid over the results, which carry their heights as
 * padding); this module measures those heights once per change, writes them as the results' padding and lays the edges.
 * It reads sizes only when the palette's own box changes (a resize observer), and does nothing while the palette is shut.
 */
import { attachEdges, updateEdges } from "../../../../packages/ui/src/edge";

/** A palette's edges, so a caller can remove them. */
export interface PaletteEdges { dispose(): void }

/** The edge's fade length in pixels: the shell's token, read where the palette is. */
const runOf = (palette: HTMLElement): number => parseFloat(getComputedStyle(palette).getPropertyValue("--sh-edge-run")) * parseFloat(getComputedStyle(document.documentElement).fontSize) || 24;

/** The space between a bar and the nearest row at rest, in pixels (the results' own padding). */
const GAP = 8;

/** Lays the progressive edge over the top (under the input) and the bottom (over the key hints) of a palette's results. */
export function attachPaletteEdges(palette: HTMLElement): PaletteEdges {
  const input = palette.querySelector<HTMLElement>(".palette-input");
  const results = palette.querySelector<HTMLElement>(".palette-results");
  const foot = palette.querySelector<HTMLElement>(".palette-foot");
  if (!input || !results || !foot) return { dispose() {} };
  // The scroller's own fade of what lies under the bar (shell.css) keys on this mark.
  results.setAttribute("data-edge-keep", "");
  const covered = (bar: HTMLElement): number => (bar.offsetHeight > 0 && getComputedStyle(bar).display !== "none" ? bar.offsetHeight : 0);
  /** The results start below the input and end above the hints; both stand over them, so the heights are padding. */
  const pad = (): void => {
    results.style.paddingTop = `${covered(input) + GAP}px`;
    results.style.paddingBottom = `${covered(foot) + GAP}px`;
  };
  // Both edges are measured before either is written, on the first placement and on each resize: one layout (#1031).
  const edges = attachEdges([
    [results, { side: "top", size: () => (covered(input) ? covered(input) + runOf(palette) : 0), run: () => runOf(palette), shield: true }],
    [results, { side: "bottom", size: () => (covered(foot) ? covered(foot) + runOf(palette) : 0), run: () => runOf(palette), shield: true }],
  ]);
  const sizes = new ResizeObserver(() => { pad(); updateEdges(edges); });
  sizes.observe(input);
  sizes.observe(foot);
  pad();
  return { dispose() { sizes.disconnect(); for (const edge of edges) edge.dispose(); results.removeAttribute("data-edge-keep"); results.style.removeProperty("padding-top"); results.style.removeProperty("padding-bottom"); } };
}
