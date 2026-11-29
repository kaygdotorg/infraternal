// SPDX-License-Identifier: AGPL-3.0-only
/** Checks the palette's case, punctuation, word-order and typo rules. */
import { expect, test } from "bun:test";
import { paletteSearchDocument, paletteSearchMatches, paletteSearchMatchesExactly, paletteSearchWords } from "./palette-search";

test("all words match in any order, without case or punctuation", () => {
  const rows = [
    "Mockup: people",
    "People · Mockup members",
    "Sessions / mockup / people / build-01",
    "mockup, additional people",
    "Mockup: devices",
  ].map(paletteSearchDocument);
  const query = paletteSearchWords("PEOPLE, mockup!");
  const found = rows.filter((row) => paletteSearchMatches(row, query));
  expect(found).toHaveLength(4);
  expect(found.every((row) => paletteSearchMatchesExactly(row, query))).toBe(true);
});

test("every query word must match", () => {
  const row = paletteSearchDocument("Mockup: people");
  expect(paletteSearchMatches(row, paletteSearchWords("people mockup"))).toBe(true);
  expect(paletteSearchMatches(row, paletteSearchWords("people settings"))).toBe(false);
});

test("case matching uses stable lowercase forms", () => {
  const row = paletteSearchDocument("ISTANBUL");
  expect(paletteSearchMatches(row, paletteSearchWords("istanbul"))).toBe(true);
});

test("one wrong, missing, extra or swapped letter still finds a word", () => {
  const row = paletteSearchDocument("Mockup: people");
  for (const misspelling of ["peoplr", "peple", "peoople", "peopel"]) {
    expect(paletteSearchMatches(row, paletteSearchWords(`mockup ${misspelling}`)), misspelling).toBe(true);
    expect(paletteSearchMatchesExactly(row, paletteSearchWords(`mockup ${misspelling}`)), misspelling).toBe(false);
  }
});

test("short words also accept a one-letter edit", () => {
  const row = paletteSearchDocument("cat");
  expect(paletteSearchMatches(row, paletteSearchWords("bat"))).toBe(true);
  expect(paletteSearchMatches(row, paletteSearchWords("ca"))).toBe(true);
});
