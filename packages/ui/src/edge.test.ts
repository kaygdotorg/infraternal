// SPDX-License-Identifier: AGPL-3.0-only
/** Covers the frame budget test independently of the current display rate. */
import { expect, test } from "bun:test";
import { judgeFrames } from "./edge";

test("edge trials count dropped frames at both supported refresh rates", () => {
  for (const rate of [60, 120]) {
    const budget = 1000 / rate;
    const frames = Array.from({ length: 40 }, (_, index) => index % 4 === 0 ? budget * 2 : budget);
    expect(judgeFrames(frames)).toEqual({ frames: 40, frameMs: budget, late: 0.25 });
  }
});

test("a known refresh interval still applies to a scroll that drops most frames", () => {
  expect(judgeFrames([16, 16, 16], 8)).toEqual({ frames: 3, frameMs: 8, late: 1 });
});
