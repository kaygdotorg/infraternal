// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The ⌘K group that lists devices is named Devices (D469 as amended 2026-12-11, #955), and a person who types the old word
 * "host" or "machine" still finds its rows through hidden search words that are never shown.
 */
import { expect, test } from "bun:test";
import type { PaletteEntry } from "./core-screen";
import { createPaletteIndex, PALETTE_NO_MATCH } from "./palette-index";
import type { SearchIndex, SearchRow } from "./search-contract";

test("the Devices group carries the old words for search only", async () => {
  let rows: readonly SearchRow[] = [];
  const index = { replace: async (next: readonly SearchRow[]) => { rows = next; }, search: async () => undefined, cancel() {}, close() {} } as SearchIndex;
  const palette = createPaletteIndex(index, (entry) => entry.label);
  const entries: PaletteEntry[] = [
    { group: "Devices", glyph: "+", label: "Add devices", hint: "" },
    { group: "Window", glyph: "", label: "Close window", hint: "" },
  ];
  palette.replace(entries);
  expect(rows[0]!.group).toBe("Devices");
  expect(rows[0]!.title).toBe("Add devices");
  expect(rows[0]!.text).toContain(" host hosts");
  expect(rows[0]!.text).toContain(" machine machines");
  expect(rows[1]!.text).not.toContain("host");
});

test("the palette's no-match line names devices, not hosts", () => {
  expect(PALETTE_NO_MATCH).toBe("No matching devices, sessions or actions.");
});
