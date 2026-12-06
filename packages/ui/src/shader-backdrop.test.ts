// SPDX-License-Identifier: AGPL-3.0-only
/** Checks the static shader's CPU sample used by the glass contrast solver. */
import { expect, test } from "bun:test";
import { modernPaletteOklab, sampleShaderBackdrop } from "./backdrop-colours";
import { THEMES } from "./themes";

test("both shader themes provide deterministic light contrast samples", () => {
  const paper = THEMES.paper!;
  const palette = modernPaletteOklab(paper);
  expect(palette.deepBase[0]).toBeGreaterThanOrEqual(0.9);
  for (const stop of palette.derived) expect(stop[0]).toBeGreaterThanOrEqual(0.9);
  for (const kind of ["mesh", "silk"] as const) {
    const samples = sampleShaderBackdrop(paper, kind, 4);
    expect(samples.length).toBeGreaterThan(0);
    expect(samples).toEqual(sampleShaderBackdrop(paper, kind, 4));
    for (const sample of samples) expect(sample.colour).toMatch(/^#[0-9a-f]{6}$/i);
  }
});
