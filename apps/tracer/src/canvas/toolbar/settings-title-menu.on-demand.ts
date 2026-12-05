// SPDX-License-Identifier: AGPL-3.0-only
/** Opens the next Settings group or its parent from the window's own title. */
import { openWindowMenu, type WindowMenuItem } from "../../../../../packages/ui/src/window-menu.on-demand";
import type { AnchoredPopover, PopoverSource } from "../../../../../packages/ui/src/anchored-popover";
import type { Ctx, WinRec } from "../context";
import { ICON } from "../views/icons";

/** Tracks the open menu for each title so a second press closes it. */
const menus = new WeakMap<HTMLElement, AnchoredPopover>();
/** Points from a Settings group back to its parent. */
const BACK = '<path d="m15 6-6 6 6 6"/>';

/** Lists sibling windows on the title. All Settings opens the list of component rows in the same place. */
export function toggleSettingsTitleMenu(cx: Ctx, rec: WinRec, source: PopoverSource): void {
  const { pill } = rec.card;
  const same = menus.get(pill);
  if (same) { same.close(source); return; }
  if (!pill.isConnected || cx.signal.aborted) return;
  const rows = cx.adapters.settings.outline?.rows();
  const component = rows?.find((row) => row.groups.some((group) => group.windowId === rec.model.id));
  if (!rows || !component) return;

  const go = (event: MouseEvent, id?: string): void => {
    const target = id ? rec.owner.wins.get(id) : undefined;
    if (!target) return;
    cx.win.setActive(target);
    const keyboard = event.detail === 0;
    cx.nav.begin();
    cx.nav.focusWindow(target, keyboard);
    if (keyboard) target.card.pill.focus({ preventScroll: true });
  };
  const show = (label: string, items: WindowMenuItem[], activatedBy: PopoverSource): void => {
    const menu = openWindowMenu(cx.stage, pill, items, activatedBy, () => {
      if (menus.get(pill) === menu) menus.delete(pill);
    }, { label, align: "centre", hug: true });
    menus.set(pill, menu);
  };
  const parents: WindowMenuItem[] = rows.map((row) => ({
    id: row.id, label: row.title, icon: row.icon, run: (event) => go(event, row.groups[0]?.windowId),
  }));
  show(component.title, [
    { id: "settings-parent", label: "All Settings", icon: BACK, run: (event) => show("Settings", parents, event.detail === 0 ? "keyboard" : "pointer") },
    ...component.groups.filter((group) => group.windowId !== rec.model.id).map((group) => ({
      id: group.id, label: group.title, icon: ICON.chevron, run: (event: MouseEvent) => go(event, group.windowId),
    })),
  ], source);
}
