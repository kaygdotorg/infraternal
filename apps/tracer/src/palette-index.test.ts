// SPDX-License-Identifier: AGPL-3.0-only
/** Checks how the shell maps worker IDs back to current palette actions. */
import { expect, test } from "bun:test";
import type { PaletteEntry } from "./core-screen";
import { createPaletteIndex } from "./palette-index";
import type { SearchIndex, SearchRow, SearchWindow } from "./search-contract";

/** The visible row for one Settings page. */
const row = (label: string): PaletteEntry => ({ label, action: label, group: "Settings", glyph: "", hint: "" });

test("a refresh keeps row IDs stable and drops results from the old catalogue", async () => {
  let rows: readonly SearchRow[] = [];
  let respond!: (results: SearchWindow) => void;
  let started!: () => void;
  const searching = new Promise<void>((resolve) => { started = resolve; });
  const worker: SearchIndex = {
    replace(next) { rows = next; return Promise.resolve(); },
    search() { started(); return new Promise((resolve) => { respond = resolve; }); },
    cancel() {},
    close() {},
  };
  const palette = createPaletteIndex(worker, (entry) => entry.label);
  const themes = row("Themes");
  palette.replace([themes, row("Layout")]);
  const id = rows[0]!.id;
  const oldResult = palette.search("theme");
  await searching;
  palette.replace([row("Developer"), themes]);
  expect(rows[1]!.id).toBe(id);
  respond({ ids: [id], more: false, count: async () => 1 });
  expect(await oldResult).toBeUndefined();
  palette.close();
});
