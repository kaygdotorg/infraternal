// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The ⌘K rows of Settings (issue #304), on demand (D188): they name every setting and so need its wording (`definitions.on-demand.ts`).
 * The palette asks for them once it is open; until they arrive it shows the group rows.
 */
import { settingDisplay } from "../../../../../packages/ui/src/setting-row";
import type { SettingValue } from "../../../../../packages/ui/src/setting-value";
import type { OutlineEntry } from "../views/settings-outline";
import type { ComponentDef } from "./catalog";
import { SETTING_DEFS, defaultOf, type SettingDef } from "./definitions.on-demand";

/** The definitions travel with the rows: one on-demand root, so the page never has an edge into the definitions themselves. */
export { SETTING_DEFS, defaultOf };
import { ICON_OF, spots } from "./model";

/**
 * ⌘K rows. A group is found by its names; a setting by its title, what it does, its technical names and its group. Only a setting
 * that is backed is offered: ⌘K must not fly to a window that has no control for it.
 */
export function entriesOf(map: readonly ComponentDef[], valueOf: (s: SettingDef, standard: SettingValue) => SettingValue, backed: (settingId: string) => boolean): OutlineEntry[] {
  const out: OutlineEntry[] = [];
  for (const { comp, group } of spots(map)) {
    const icon = ICON_OF[comp.icon];
    out.push({ label: `${comp.title} › ${group.title}`, hint: "settings", icon, action: `canvas:settings:${comp.id}.${group.id}` });
    if (group.people) out.push({ label: "Invite someone", hint: "People", icon, action: "canvas:settings:people.everyone.invite" });
    for (const s of [...(group.settings ?? []).filter(backed), ...(group.embedded ?? [])].map((id) => SETTING_DEFS[id]!)) {
      // The row shows where the setting lives and its value; what it does and its technical names only find it. They were part of
      // the shown hint, which an ellipsis hid until a narrow palette put hints under their names (#1092).
      const hint = `${comp.title} › ${group.title}, ${settingDisplay.formatValue(s.spec, valueOf(s, defaultOf(s)))}`;
      out.push({ label: s.title, hint, search: `${hint} ${s.explain} ${s.keywords ?? ""}`, icon, action: `canvas:settings:${comp.id}.${group.id}.${s.id}` });
    }
  }
  return out;
}

