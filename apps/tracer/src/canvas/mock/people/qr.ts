// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A stand-in picture where the invite's QR code would be (#643 mockup). It has the three corner squares and a filled
 * grid derived from the text, so the layout and size can be judged, but it does not scan. Drawing a real code needs a
 * decision on how (a library, or the server drawing it), which a mockup does not make.
 */

/** Modules along one side, as in a mid-size code that holds a link. */
const SIDE = 29;
/** The quiet zone a scanner needs around the code, in modules. */
const QUIET = 2;

/** True inside one of the three finder squares (with their one-module gap), whose modules are fixed. */
function finder(x: number, y: number): boolean | undefined {
  for (const [ox, oy] of [[0, 0], [SIDE - 7, 0], [0, SIDE - 7]] as const) {
    const dx = x - ox, dy = y - oy;
    if (dx < -1 || dy < -1 || dx > 7 || dy > 7) continue;
    const ring = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
    return ring === 3 || ring <= 1;
  }
  return undefined;
}

/** Returns the SVG picture for `text`. Dark on white in every theme, as a scannable code must be. */
export function sampleQr(text: string): SVGSVGElement {
  // A small deterministic generator seeded by the text, so a new link visibly draws a new picture.
  let state = 2166136261;
  for (let i = 0; i < text.length; i++) state = Math.imul(state ^ text.charCodeAt(i), 16777619) >>> 0;
  let path = "";
  for (let y = 0; y < SIDE; y++) {
    for (let x = 0; x < SIDE; x++) {
      state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
      if (finder(x, y) ?? (state >>> 28) > 7) path += `M${x + QUIET} ${y + QUIET}h1v1h-1z`;
    }
  }
  const box = SIDE + QUIET * 2;
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.setAttribute("viewBox", `0 0 ${box} ${box}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", "QR code of the invite link (sample picture)");
  svg.setAttribute("shape-rendering", "crispEdges");
  // Inline styles: the window's icon rules stroke every SVG in the text colour, which would paint over the modules.
  svg.innerHTML = `<rect width="${box}" height="${box}" style="fill:#fff;stroke:none"/><path style="fill:#000;stroke:none" d="${path}"/>`;
  return svg;
}
