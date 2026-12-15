// SPDX-License-Identifier: AGPL-3.0-only
/** Holds the rule that decides which palette groups put descriptions under their names (palette-fit.ts, #1092). */
import { describe, expect, test } from "bun:test";
import { stackedGroups } from "./palette-fit";

/** Ten pixels a character in either font, so the widths in the cases are easy to read. */
const width = (text: string): number => text.length * 10;

describe("stackedGroups", () => {
  test("a group stacks as a whole when one of its rows does not fit, and the other groups stay on one line", () => {
    const rows = [
      { group: "Theme", label: "Solid", hint: "100% tint" }, // 50 + 8 + 90 = 148
      { group: "Theme", label: "Frosted", hint: "50% tint, 50% blur" }, // 70 + 8 + 180 = 258
      { group: "Go to", label: "Console", hint: "section" }, // 70 + 8 + 70 = 148
    ];
    expect([...stackedGroups(rows, 200, 8, width)]).toEqual(["Theme"]);
    expect([...stackedGroups(rows, 258, 8, width)]).toEqual([]);
    expect([...stackedGroups(rows, 140, 8, width)].sort()).toEqual(["Go to", "Theme"]);
  });

  test("a pixel of slack keeps sub-pixel widths from flipping a row, and a row with no description never stacks", () => {
    expect([...stackedGroups([{ group: "A", label: "abc", hint: "de" }], 57, 8, width)]).toEqual([]);
    expect([...stackedGroups([{ group: "A", label: "abc", hint: "de" }], 56.9, 8, width)]).toEqual(["A"]);
    expect([...stackedGroups([{ group: "A", label: "a very long name", hint: "" }], 10, 8, width)]).toEqual([]);
  });

  test("no room yet (a hidden palette) decides nothing", () => {
    expect([...stackedGroups([{ group: "A", label: "abc", hint: "de" }], 0, 8, width)]).toEqual([]);
  });
});
