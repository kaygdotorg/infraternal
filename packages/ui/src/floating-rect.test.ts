// SPDX-License-Identifier: AGPL-3.0-only
/** The floating card's geometry: moves and resizes stay inside the stage and between the limits, shares round-trip. */
import { describe, expect, test } from "bun:test";
import { clampRect, limitsFor, moveRect, rectOfShare, resizeRect, shareOf, type Edge8, type Rect } from "./floating-rect";

/** The screen the card floats on in these tests. */
const stage = { w: 1000, h: 700 };
/** The card's size limits on that screen. */
const limits = limitsFor(stage, 320, 200, 8, 900, 600);
/** Where each drag or resize starts. */
const start: Rect = { x: 300, y: 200, w: 400, h: 300 };

describe("moveRect", () => {
  test("follows the pointer 1:1 inside the stage", () => expect(moveRect(start, 50, -20, stage, limits)).toEqual({ x: 350, y: 180, w: 400, h: 300 }));
  test("stops at every border with the margin", () => {
    expect(moveRect(start, -999, -999, stage, limits)).toEqual({ x: 8, y: 8, w: 400, h: 300 });
    expect(moveRect(start, 999, 999, stage, limits)).toEqual({ x: 592, y: 392, w: 400, h: 300 });
  });
});

describe("resizeRect", () => {
  const edges: Edge8[] = ["n", "e", "s", "w", "ne", "nw", "se", "sw"];
  test("the edge opposite the one dragged stays still", () => {
    const e = resizeRect("e", start, 40, 0, stage, limits); expect([e.x, e.w]).toEqual([300, 440]);
    const w = resizeRect("w", start, -40, 0, stage, limits); expect([w.x + w.w, w.x]).toEqual([700, 260]);
    const n = resizeRect("n", start, 0, -30, stage, limits); expect([n.y + n.h, n.h]).toEqual([500, 330]);
    const s = resizeRect("s", start, 0, 30, stage, limits); expect([s.y, s.h]).toEqual([200, 330]);
  });
  test("a corner moves two edges", () => expect(resizeRect("nw", start, -20, -10, stage, limits)).toEqual({ x: 280, y: 190, w: 420, h: 310 }));
  test("the size stops at the minimum and the far edge holds still", () => {
    const w = resizeRect("w", start, 999, 0, stage, limits); expect([w.w, w.x + w.w]).toEqual([320, 700]);
    const n = resizeRect("n", start, 0, 999, stage, limits); expect([n.h, n.y + n.h]).toEqual([200, 500]);
  });
  test("the size stops at the maximum and at the stage", () => {
    expect(resizeRect("se", start, 999, 999, stage, limits)).toEqual({ x: 300, y: 200, w: 692, h: 492 });
    const west = resizeRect("w", start, -999, 0, stage, limits); expect([west.x, west.x + west.w]).toEqual([8, 700]);
  });
  test("every result of every edge stays inside the stage and the limits", () => {
    for (const edge of edges) for (const dx of [-2000, -50, 0, 50, 2000]) for (const dy of [-2000, -50, 0, 50, 2000]) {
      const r = resizeRect(edge, start, dx, dy, stage, limits);
      expect(r.w).toBeGreaterThanOrEqual(limits.minW); expect(r.w).toBeLessThanOrEqual(limits.maxW);
      expect(r.h).toBeGreaterThanOrEqual(limits.minH); expect(r.h).toBeLessThanOrEqual(limits.maxH);
      expect(r.x).toBeGreaterThanOrEqual(8); expect(r.y).toBeGreaterThanOrEqual(8);
      expect(r.x + r.w).toBeLessThanOrEqual(992); expect(r.y + r.h).toBeLessThanOrEqual(692);
    }
  });
});

describe("shares", () => {
  test("round-trip on the same stage", () => expect(rectOfShare(shareOf(start, stage), stage, limits)).toEqual(start));
  test("a smaller stage holds the card inside", () => {
    const small = { w: 500, h: 400 }, tight = limitsFor(small, 320, 200, 8, 900, 600);
    const r = rectOfShare(shareOf(start, stage), small, tight);
    expect(r.x + r.w).toBeLessThanOrEqual(492); expect(r.y + r.h).toBeLessThanOrEqual(392); expect(r.w).toBeGreaterThanOrEqual(320);
  });
  test("a stage smaller than the minimum shrinks the minimum so the card still fits", () => {
    const tiny = { w: 300, h: 500 }, l = limitsFor(tiny, 320, 200, 8);
    expect(clampRect(start, tiny, l).w).toBe(284);
  });
});
