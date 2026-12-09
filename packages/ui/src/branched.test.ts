// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Covers the branch drawing of the sidebar tree: a host's sessions hang from the host on a trunk of their own, one step in,
 * and the lit way to a session runs through its host (owner, 2026-12-08: "shouldn't shell be indented under hd01?").
 */
import { expect, test } from "bun:test";
import { branchPaths, type BranchGeometry, type BranchRow } from "./branched";

/** The trunk 12 px in, 20 px a step, 4 px corners and stubs: small whole numbers keep the expected paths readable. */
const geometry: BranchGeometry = { x: 12, step: 20, radius: 4, stub: 4 };
/** Rows 28 px tall: a host (mark 16 px), its two sessions, a second host, its one session. */
const rows: BranchRow[] = [
  { center: 14, parent: -1, markHalf: 8 },
  { center: 42, parent: 0, markHalf: 8 },
  { center: 70, parent: 0, markHalf: 8 },
  { center: 98, parent: -1, markHalf: 8 },
  { center: 126, parent: 3, markHalf: 8 },
];

test("hosts hang from the section's trunk and sessions from their host's trunk, one step in", () => {
  const { dim } = branchPaths(rows, geometry);
  // The section's trunk runs to its last host only, with a curve into each host.
  expect(dim).toContain("M 12 0 V 94");
  expect(dim).toContain("M 12 10 Q 12 14 16 14 H 20");
  expect(dim).toContain("M 12 94 Q 12 98 16 98 H 20");
  // Each host's trunk starts under its mark and ends at its own last session: it never runs on into the next host.
  expect(dim).toContain("M 32 22 V 66");
  expect(dim).toContain("M 32 106 V 122");
  for (const center of [42, 70, 126]) expect(dim).toContain(`M 32 ${center - 4} Q 32 ${center} 36 ${center} H 40`);
  // No session is drawn on the section's trunk.
  for (const center of [42, 70, 126]) expect(dim).not.toContain(`M 12 ${center - 4} Q`);
});

test("the lit way to a session runs through its host; to a host, straight from the trunk", () => {
  const paths = branchPaths(rows, geometry);
  expect(paths.lit(4)).toBe("M 12 0 V 94 M 12 94 Q 12 98 16 98 H 20 M 32 106 V 122 M 32 122 Q 32 126 36 126 H 40");
  expect(paths.lit(0)).toBe("M 12 0 V 10 M 12 10 Q 12 14 16 14 H 20");
  expect(paths.lit(9)).toBe("");
});

test("a flat list draws as before: one trunk, a curve per row", () => {
  const flat = rows.map((row) => ({ ...row, parent: -1 }));
  const { dim } = branchPaths(flat, geometry);
  expect(dim.match(/Q/g)?.length).toBe(5);
  expect(dim.startsWith("M 12 0 V 122")).toBe(true);
  expect(branchPaths([], geometry).dim).toBe("");
});
