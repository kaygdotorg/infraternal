// SPDX-License-Identifier: AGPL-3.0-only
/** The palette's one ranking rule: a group with a row whose title is, or starts with, what was typed is listed first. */
import { expect, test } from "bun:test";
import { rankByTitle, titleMatches } from "./palette-rank";

test("title search ignores case and a leading article, and matches words in any order", () => {
  expect(titleMatches("The Infraternal Multiplexer", "infraternal multiplexer")).toBe(true);
  expect(titleMatches("The Infraternal Multiplexer", "the infraternal")).toBe(true);
  expect(titleMatches("Keys and how long they last", "KEYS")).toBe(true);
  expect(titleMatches("Keys and how long they last", "keys and how long they last")).toBe(true);
  expect(titleMatches("A guide to keys", "guide")).toBe(true);
  expect(titleMatches("Mockup: people", "people mockup")).toBe(true);
  expect(titleMatches("Keys and how long they last", "long")).toBe(true);
});

test("every query word must match, and an empty query matches no title", () => {
  expect(titleMatches("Mockup: people", "mockup device")).toBe(false);
  expect(titleMatches("Keys", "")).toBe(false);
  expect(titleMatches("Keys", "   ")).toBe(false);
});

test("the group of a matching row moves to the front; every other order is kept", () => {
  const rows = [
    { group: "Settings", label: "Offer To Switch" },
    { group: "Settings", label: "Theme" },
    { group: "Docs", label: "Terminal › The Infraternal Multiplexer", title: "The Infraternal Multiplexer" },
    { group: "Docs", label: "Offer to switch", title: undefined },
    { group: "Fonts", label: "Geist Mono" },
  ];
  expect(rankByTitle(rows, "infraternal multiplexer").map((row) => row.label)).toEqual([
    "Terminal › The Infraternal Multiplexer", "Offer to switch", "Offer To Switch", "Theme", "Geist Mono",
  ]);
});

test("exact and prefix titles rank before unordered and typo matches", () => {
  const rows = [
    { group: "Unrelated", label: "Other row" },
    { group: "Unordered", label: "People mockup", title: "People: mockup" },
    { group: "Prefix", label: "Mockup people guide", title: "Mockup: people guide" },
    { group: "Typo", label: "Mockup peple", title: "Mockup: peple" },
    { group: "Exact", label: "Mockup people", title: "Mockup: people" },
  ];
  expect(rankByTitle(rows, "mockup people").map((row) => row.group)).toEqual(["Exact", "Prefix", "Unordered", "Typo", "Unrelated"]);
});

test("with no title match the very same list comes back", () => {
  const rows = [{ group: "Settings", label: "Offer To Switch" }, { group: "Docs", label: "Terminal › The Infraternal Multiplexer", title: "The Infraternal Multiplexer" }];
  expect(rankByTitle(rows, "switch")).toBe(rows);
  expect(rankByTitle(rows, "")).toBe(rows);
});
