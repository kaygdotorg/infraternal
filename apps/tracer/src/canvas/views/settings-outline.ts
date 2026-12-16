// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shape of Settings when it is a cluster of rows (issue #304): a ROW is a component (Mesh), a WINDOW in the row is one
 * group of it (Keys). A settings source that has this `outline` lets the rest of the canvas show the same nesting without
 * knowing what the settings are: the sidebar lists Settings › Mesh › Keys, the top breadcrumb names the focused window the
 * same way, and ⌘K jumps to a group or to one setting.
 */

/**
 * Where a setting's value lives. A setting without one shows no control: there is nothing to save it to (a window that has
 * nothing to show is hidden, #568). `write` resolves to a sentence when the store refused the value.
 */
export interface SettingBacking {
  /** The stored value; undefined when this person cannot read it (the row then says so). */
  read(): Promise<SettingValue | undefined>;
  write(value: SettingValue): Promise<string | void>;
}

import type { SettingValue } from "../../../../../packages/ui/src/setting-value";

export interface OutlineGroup { id: string; title: string; windowId: string }
export interface OutlineRow { id: string; title: string; /** Inner SVG on the 24 grid. */ icon: string; groups: OutlineGroup[] }
/** One palette row of Settings: a group or a single setting, what it shows, and where choosing it goes. */
export interface OutlineEntry {
  label: string;
  /** What the row shows beside or under its name: where the setting lives and its value. Kept short, since it is on screen. */
  hint: string;
  icon: string;
  /** A `canvas:settings:<target>` action. */
  action: string;
  /** The words that find the row, never shown: its hint, what the setting does and its technical names (#1092). */
  search?: string;
}

export interface SettingsOutline {
  /** The rows the viewer may see, top to bottom. */
  rows(): OutlineRow[];
  /** ⌘K rows: one per group and one per setting. */
  entries(): OutlineEntry[];
  /** Tells the palette when `entries` has more to show than it returned (the wording of the settings loads on demand). */
  onEntries?(run: () => void): () => void;
  /** Where an action target points: the window to bring into view and, for one setting, the row to show in it. */
  locate(target: string): Promise<{ windowId: string; settingId?: string } | undefined>;
  /** Shows a setting's row inside its window (scrolled into view, with a faint fill that fades). */
  reveal(windowId: string, settingId: string): void;
}
