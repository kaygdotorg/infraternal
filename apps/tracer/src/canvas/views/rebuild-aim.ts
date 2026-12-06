// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Whether a rebuilt view's active window gets the camera's aim again (`cx.view.replace`, #580, J1916).
 *
 * A rebuild replaces every window record of a view. A flight that was heading to the active window must keep heading to the
 * rebuilt one, and must arrive with its group scrolled to its row. A camera at rest never moves because of a rebuild: the
 * rebuild gives every column its scroll offset back instead, so the screen shows what it showed. A flight aimed somewhere
 * else (a swipe to another column while a window elsewhere stays active) is the person's and keeps its aim.
 */
import type { Rect } from "../layout/geometry";

/** A camera framing: centre in world coordinates and zoom. */
export interface Aim { cx: number; cy: number; z: number }

/** What the decision reads. Rectangles and points are in world coordinates. */
export interface RebuildAimInput {
  /** Where the camera is heading (its target), or undefined when nothing aims it (a free camera, a gesture). */
  aim: Aim | undefined;
  /** Where the camera is now. */
  cam: Aim;
  /** Whether the camera is writing frames (a flight or a gesture). */
  moving: boolean;
  /** The rebuilt view's frame. */
  frame: Rect;
  /** The rebuilt active window's box. */
  win: Rect;
  /** The viewport size in screen pixels. */
  vw: number;
}

/**
 * True when the camera should be sent to the rebuilt active window again (`focusWindow`, animated): the camera is still on its
 * way (moving, or aimed but not yet there), its aim lies in this view, and the aim frames the active window (the window's
 * centre is inside the width the aim shows). False at rest at the aim, and for an aim at another column or view.
 */
export function reaimAfterRebuild({ aim, cam, moving, frame, win, vw }: RebuildAimInput): boolean {
  if (!aim) return false;
  const inView = aim.cx >= frame.x && aim.cx <= frame.x + frame.w && aim.cy >= frame.y && aim.cy <= frame.y + frame.h;
  if (!inView) return false;
  const there = !moving && Math.abs(aim.cx - cam.cx) < 1 && Math.abs(aim.cy - cam.cy) < 1 && Math.abs(aim.z - cam.z) < 1e-3;
  if (there) return false;
  const half = vw / aim.z / 2, centre = win.x + win.w / 2;
  return centre >= aim.cx - half && centre <= aim.cx + half;
}
