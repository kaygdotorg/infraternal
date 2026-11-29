// SPDX-License-Identifier: AGPL-3.0-only
/** QR rendering for a one-time People link. */

/** Draw the server's QR modules at integer coordinates with a four-module quiet zone. */
export function inviteQr(rows: readonly string[]): HTMLCanvasElement {
  const quiet = 4;
  const side = rows.length;
  const canvas = document.createElement("canvas");
  canvas.setAttribute("role", "img");
  canvas.setAttribute("aria-label", "QR code of the invite link");
  canvas.width = canvas.height = side + quiet * 2;
  const ctx = canvas.getContext("2d")!;
  ctx.fillStyle = "#fff";
  ctx.fillRect(0, 0, canvas.width, canvas.height);
  ctx.fillStyle = "#000";
  for (const [y, row] of rows.entries()) {
    for (let x = 0; x < side; x++) if (row[x] === "1") ctx.fillRect(x + quiet, y + quiet, 1, 1);
  }
  return canvas;
}
