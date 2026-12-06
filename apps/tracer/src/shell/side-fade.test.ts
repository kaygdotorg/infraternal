// SPDX-License-Identifier: AGPL-3.0-only
/** The side fade's mask: none for a whole window, one clear end for each side that is cut. */
import { expect, test } from "bun:test";
import { sideMask } from "./side-fade";

test("a window that is wholly in view has no mask", () => {
  expect(sideMask(0, 0)).toBe("");
  expect(sideMask(0.4, 0.5)).toBe("");
});

test("only the side that is cut fades", () => {
  expect(sideMask(0, 100)).toBe("linear-gradient(90deg, #000 0, #000 calc(100% - 148px), transparent calc(100% - 100px))");
  expect(sideMask(30, 0)).toBe("linear-gradient(90deg, transparent 30px, #000 78px, #000 100%)");
});
