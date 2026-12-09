// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Settings sidebar gives each page a mark of its own (#691). Before this, every page of a component carried the
 * component's mark, so Profile, Passkeys, Admin Window, Recovery, Apps and Browser Extension all showed the same person.
 * The test registers the real Settings pages into a stand-in registry, lays them out the way the shell's sidebar does
 * (one flat list sorted by `order`, see `leavesOf` in shell/index.ts), and checks the marks there.
 */
import { describe, expect, test } from "bun:test";
import { SETTINGS_MAP } from "../../canvas/settings-rows/catalog";
import type { WindowDefinition, WindowRegistry } from "../registry";
import type { SettingsDependencies } from "./settings.on-demand";

// The page module reads `matchMedia` while it loads (canvas/dom.ts); a stand-in that never matches is enough here.
const previous = globalThis.matchMedia;
globalThis.matchMedia = (() => ({ matches: false, addEventListener() {}, removeEventListener() {} })) as unknown as typeof matchMedia;
const { registerSettings } = await import("./settings.on-demand");
if (previous) globalThis.matchMedia = previous;
else Reflect.deleteProperty(globalThis, "matchMedia");

/** The Settings pages a wide screen lists, in sidebar order, with the whole catalog available. */
function sidebarRows(): { title: string; icon: string; catalog: boolean }[] {
  const definitions: WindowDefinition[] = [];
  const registry = { register: (definition: WindowDefinition) => { definitions.push(definition); return () => {}; } } as unknown as WindowRegistry;
  const deps = {
    rows: { map: () => SETTINGS_MAP },
    core: { addPaletteProvider: () => () => {}, refreshPalette() {}, usePaletteIndex: () => () => {} },
    open() {},
  } as unknown as SettingsDependencies;
  const stop = registerSettings(registry, deps);
  stop();
  return definitions
    .filter((definition) => definition.route && !definition.phoneOnly && definition.navigation?.() !== undefined && definition.kind !== "overview")
    .sort((a, b) => (a.order ?? 50) - (b.order ?? 50))
    .map((definition) => ({ title: definition.title, icon: definition.icon, catalog: definition.order === 10 || definition.order === 60 || definition.order === 90 }));
}

describe("Settings sidebar marks", () => {
  test("no two neighbouring rows share a mark", () => {
    const rows = sidebarRows();
    expect(rows.length).toBeGreaterThan(10);
    const repeats = rows.slice(1).flatMap((row, index) => row.icon === rows[index]!.icon ? [`${rows[index]!.title} / ${row.title}`] : []);
    expect(repeats).toEqual([]);
  });

  test("every catalog page has a mark no other catalog page uses", () => {
    const pages = sidebarRows().filter((row) => row.catalog);
    const owner = new Map<string, string>();
    const clashes = pages.flatMap((row) => {
      const first = owner.get(row.icon);
      owner.set(row.icon, first ?? row.title);
      return first ? [`${first} / ${row.title}`] : [];
    });
    expect(clashes).toEqual([]);
  });
});
