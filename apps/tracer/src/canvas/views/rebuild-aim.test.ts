// SPDX-License-Identifier: AGPL-3.0-only
/**
 * When `cx.view.replace` sends the camera to the rebuilt active window again (#580, J1916, `rebuild-aim.ts`). A camera at rest
 * never moves because of a rebuild; a flight keeps its aim on the active window; a flight aimed elsewhere is left alone.
 * The view is three columns of 400 world px; the viewport shows one column (400 px at zoom 1).
 */
import { expect, test } from "bun:test";
import { reaimAfterRebuild, type RebuildAimInput } from "./rebuild-aim";

const frame = { x: 0, y: 0, w: 1200, h: 900 };
/** The active window: the third column. */
const win = { x: 800, y: 0, w: 400, h: 900 };
/** The camera framing column `i` (0, 1, 2) of the view. */
const atColumn = (i: number) => ({ cx: 200 + 400 * i, cy: 450, z: 1 });
const base: RebuildAimInput = { aim: atColumn(2), cam: atColumn(2), moving: false, frame, win, vw: 400 };

test("a camera resting on another column than the active window's does not move (a swipe left the window active)", () => {
  expect(reaimAfterRebuild({ ...base, aim: atColumn(0), cam: atColumn(0) })).toBe(false);
});

test("a camera resting on the active window does not move either: the rebuild gives the columns their offsets back", () => {
  expect(reaimAfterRebuild(base)).toBe(false);
});

test("a flight heading to the active window keeps heading to the rebuilt one", () => {
  expect(reaimAfterRebuild({ ...base, cam: atColumn(0), moving: true })).toBe(true);
  // Aimed in the same task as the rebuild, before its first frame: not moving yet, and not there.
  expect(reaimAfterRebuild({ ...base, cam: atColumn(0), moving: false })).toBe(true);
});

test("a flight aimed at another column, or at another view, keeps its own aim", () => {
  expect(reaimAfterRebuild({ ...base, aim: atColumn(0), cam: atColumn(1), moving: true })).toBe(false);
  expect(reaimAfterRebuild({ ...base, aim: { cx: 3000, cy: 450, z: 1 }, cam: atColumn(1), moving: true })).toBe(false);
});

test("a free camera (no aim) is the person's", () => {
  expect(reaimAfterRebuild({ ...base, aim: undefined, moving: true })).toBe(false);
});
