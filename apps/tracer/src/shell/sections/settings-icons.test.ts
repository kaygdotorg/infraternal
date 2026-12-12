// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Settings sidebar gives each page a mark of its own (#840, #691). Before this, every page of a component carried the
 * component's mark, so Profile, Passkeys, Admin Window, Recovery, Apps and Browser Extension all showed the same person.
 * The test registers the pages `registerSettings` owns (the catalog pages, This device, Developer) into a stand-in registry,
 * lays them out the way the shell's sidebar does (sorted by `order`, see `leavesOf` in shell/index.ts) and checks the marks.
 * Pages other sections register (Access, People, Connection) are left to test/settings-sidebar-icons.spec.ts, which reads
 * the live sidebar.
 */
import { describe, expect, test } from "bun:test";
import { SETTINGS_MAP } from "../../canvas/settings-rows/catalog";
import type { WindowDefinition, WindowRegistry } from "../registry";
import type { SettingsDependencies } from "./settings.on-demand";

/**
 * The page module reads `matchMedia` while it loads (canvas/dom.ts keeps the result). A stand-in that never matches is
 * installed only when this process has none, so a real or earlier stub is never replaced, and it is removed even if the
 * import throws. "None" means no callable `matchMedia`: a file that restores an absent global by assigning `undefined`
 * leaves the name present but unusable, and a failed load of canvas/dom.ts stays cached for the whole run (#904).
 */
const { registerSettings } = await (async () => {
  if (typeof globalThis.matchMedia === "function") return import("./settings.on-demand");
  globalThis.matchMedia = (() => ({ matches: false, addEventListener() {}, removeEventListener() {} })) as unknown as typeof matchMedia;
  try {
    return await import("./settings.on-demand");
  } finally {
    Reflect.deleteProperty(globalThis, "matchMedia");
  }
})();

/** The page kinds of the product catalog, as `registerSettings` names them (`<component>-<group>`). */
const CATALOG_KINDS = new Set(SETTINGS_MAP.flatMap((comp) => comp.groups.map((group) => `${comp.id}-${group.id}`)));

/** One row of the Settings sidebar as this test sees it. */
interface Row { readonly kind: string; readonly title: string; readonly icon: string }

/** The Settings pages a wide screen lists, in sidebar order, with the whole catalog available. */
function sidebarRows(): Row[] {
  const definitions: WindowDefinition[] = [];
  const registry = { register: (definition: WindowDefinition) => { definitions.push(definition); return () => {}; } } as unknown as WindowRegistry;
  const deps = {
    rows: { map: () => SETTINGS_MAP },
    core: { addPaletteProvider: () => () => {}, refreshPalette() {}, usePaletteIndex: () => () => {} },
    open() {},
  } as unknown as SettingsDependencies;
  registerSettings(registry, deps)();
  return definitions
    .filter((definition) => definition.route && !definition.phoneOnly && definition.navigation?.() !== undefined && definition.kind !== "overview")
    .sort((a, b) => (a.order ?? 50) - (b.order ?? 50))
    .map(({ kind, title, icon }) => ({ kind, title, icon }));
}

describe("Settings sidebar marks", () => {
  test("every row has inner glyph markup the sidebar draws as is", () => {
    // `leavesOf` swaps a whole `<svg>` for the gear, so a page handing one over would quietly show the wrong mark.
    const bad = sidebarRows().filter((row) => !row.icon || row.icon.trimStart().startsWith("<svg")).map((row) => row.title);
    expect(bad).toEqual([]);
  });

  test("no two neighbouring rows share a mark", () => {
    const rows = sidebarRows();
    expect(rows.length).toBeGreaterThan(10);
    const repeats = rows.slice(1).flatMap((row, index) => row.icon === rows[index]!.icon ? [`${rows[index]!.title} / ${row.title}`] : []);
    expect(repeats).toEqual([]);
  });

  test("every catalog page has a mark no other catalog page uses", () => {
    const pages = sidebarRows().filter((row) => CATALOG_KINDS.has(row.kind));
    expect(pages.length).toBe(CATALOG_KINDS.size - 3); // Layout, Access and People are not this module's pages (`owned`).
    const owner = new Map<string, string>();
    const clashes = pages.flatMap((row) => {
      const first = owner.get(row.icon);
      owner.set(row.icon, first ?? row.title);
      return first ? [`${first} / ${row.title}`] : [];
    });
    expect(clashes).toEqual([]);
  });
});
