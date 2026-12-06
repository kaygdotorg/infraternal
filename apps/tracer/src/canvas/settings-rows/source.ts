// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Settings rows as a `SettingsSource` (issue #304): the outline the sidebar, the breadcrumb and ⌘K read, and the render of one
 * window. The product and the mockup's test double both build it; they differ only in what they back (`backing`) and fill in (`data`).
 *
 * The window bodies (`body.on-demand.ts`, with the setting rows and the panels) load the first time a Settings window is drawn, never on the
 * first screen (D188); the outline is small and static because the sidebar needs it at once.
 */
import type { SettingsSource } from "../views/settings-body.on-demand";
import { onDemand } from "../../on-demand";
import type { SettingValue } from "../../../../../packages/ui/src/setting-value";
import type { SettingDef } from "./definitions.on-demand";
import type { OutlineEntry } from "../views/settings-outline";
import type { ComponentDef } from "./catalog";
import { rowsOf, spotBySection, visibleMap } from "./model";
import { routesSource } from "../mesh/networks";
import { updatesSource } from "../updates/source";

/** What a viewer's Settings source supplies: who is an administrator, what it stores, and what it lists. Absent parts mean the windows that need them are hidden (#568). */
export interface RowsOptions {
  /** Whether the viewer sees the administrator rows (Machines, Mesh, Sharing). */
  admin(): boolean;
  backing?: SettingsSource["backing"];
  data?: SettingsSource["data"];
  /** The live API-key list and Revoke for the group that shows keys. */
  keys?: SettingsSource["keys"];
  /** The section ids the source renders itself; "devices" offers the Devices panel. */
  sections?: readonly string[];
  /** Render the People group for the signed-in administrator. */
  people?: SettingsSource["render"];
  /** The value ⌘K shows beside a setting; its default when absent. */
  value?(setting: SettingDef, standard: SettingValue): SettingValue;
}

/**
 * What the Settings view is built from: the rows and windows this viewer's source has something to show in. The view, the
 * sidebar, the breadcrumb and ⌘K all read it, so a window with nothing in it is hidden everywhere at once (#568).
 */
export type RowsSource = Pick<SettingsSource, "outline" | "render" | "backing" | "data" | "keys"> & { map(): ComponentDef[] };

/** Builds the Settings source (outline, render, `map`) from what `options` back and fill in; the product and the test double both use it. */
export function createRowsSource(options: RowsOptions): RowsSource {
  const backed = (id: string): boolean => options.backing?.(id) !== undefined;
  const map = () => visibleMap(options.admin(), {
    backed,
    hasData: (comp, group) => { const d = options.data?.(comp, group); return Boolean(d?.facts?.length || options.keys?.(comp, group)); },
    devices: options.sections?.includes("devices") ?? false,
    networks: routesSource() !== undefined,
    updates: updatesSource() !== undefined,
    people: options.people !== undefined,
  });
  // The wording of every setting loads when ⌘K first asks for the rows (D188); the palette is told when it has arrived.
  let entries: typeof import("./entries.on-demand") | undefined, loading = false;
  const waiting = new Set<() => void>();
  return {
    map,
    ...(options.backing ? { backing: options.backing } : {}),
    ...(options.data ? { data: options.data } : {}),
    ...(options.keys ? { keys: options.keys } : {}),
    outline: { rows: () => rowsOf(map()), entries: (): OutlineEntry[] => {
      if (entries) return entries.entriesOf(map(), options.value ?? ((_s, standard) => standard), backed);
      if (!loading) {
        loading = true;
        void onDemand(() => import("./entries.on-demand")).then((e) => { entries = e; for (const run of waiting) run(); }, () => { loading = false; });
      }
      return [];
    },
    onEntries: (run: () => void): (() => void) => { waiting.add(run); return () => { waiting.delete(run); }; }, locate: async (target) => (await onDemand(() => import("./locate.on-demand"))).locate(map(), target), reveal: (windowId, settingId) => {
      if (options.people && windowId === "s-people-everyone" && settingId === "invite") {
        window.dispatchEvent(new Event("tracer:people-invite"));
        return;
      }
      void onDemand(() => import("./body.on-demand")).then((mod) => { mod.revealSetting(windowId, settingId); });
    } },
    render(section, pane, cx) {
      const spot = spotBySection(map(), section);
      if (!spot) return undefined;
      if (spot.group.people) return options.people?.(section, pane, cx);
      let gone = false, stop: (() => void) | undefined;
      void onDemand(() => import("./body.on-demand")).then((mod) => {
        if (!gone) stop = mod.renderGroup(
          cx, pane, `s-${section}`, spot, () => cx.state.currentView === "settings", undefined, cx.nav.onLockChange,
        );
      });
      return () => { gone = true; stop?.(); };
    },
  };
}
