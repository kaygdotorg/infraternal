// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The window where the person says which device is the computer their server runs on (D512, server-own-device.md §7.4
 * option (a)). It lists the devices that can open terminals and remembers the one picked; from then on, opening the
 * server's name opens a terminal on that device, by its installation ID. "None of these" takes the choice back.
 *
 * The pick grants nothing: it only chooses which device the server's name reaches, and every open still goes through
 * that device's pinned key. A name is shown to tell devices apart but never used to find one (#901 G3).
 */
import { createGroupedList, type ListGroup, type ListItem } from "../../../../../packages/ui/src/grouped-list";
import { hostIconMarkup } from "../../../../../packages/ui/src/host-icons";
import { ICONS } from "../../../../../packages/ui/src/icons";
import type { MountedView, ViewContext, WindowTarget } from "../registry";
import { consoleHosts, type TerminalServices } from "./console-terminal";

/** What the chooser reads and changes: the server's computer name and the live service's choice. */
export interface OwnDeviceServices {
  /** The name of the computer the server runs on, as the page learned it at sign-in. */
  readonly name: string;
  /** The chosen device's installation ID, or `undefined`. */
  get(): string | undefined;
  /** Choose a listed device, or clear with `undefined`; false when the service refused it. */
  choose(id: string | undefined): boolean;
}

/** The chooser window. It is not kept in the layout: it is a step, not a place. */
export const ownDeviceTarget: WindowTarget = { section: "console", kind: "own-device", ref: "" };

/** Row ID of "None of these". Device rows use the installation ID, which never takes this shape. */
const NONE = "own-device:none";

/**
 * The devices the person can pick, with the Console's labels (a shared name shows the login too). Two devices can still
 * share a label (same name, same login): each of those then says the start of its installation ID in its detail line,
 * where IDs belong (TASTE "Machines are called by their names"), so the rows can be told apart (#901 G3).
 */
export function ownDeviceGroups(services: TerminalServices, own: OwnDeviceServices): ListGroup[] {
  const chosen = own.get();
  const listed = consoleHosts(services).filter(({ host }) => host.id !== "embedded");
  const sharing = new Map<string, string[]>();
  for (const { host, label } of listed) sharing.set(label, [...(sharing.get(label) ?? []), host.id]);
  const items: ListItem[] = listed.map(({ host, label }) => ({
    id: host.id,
    title: label,
    mark: hostIconMarkup(host.os ?? "unknown", "ui-host-mark"),
    ...(sharing.get(label)!.length > 1 ? { detail: `Device ID ${distinctStart(host.id, sharing.get(label)!)}` } : {}),
    ...(host.id === chosen ? { trailing: "Chosen" } : {}),
  }));
  const groups: ListGroup[] = [{ id: "devices", heading: `The device on ${own.name}`, items, empty: `No devices yet. Set one up on ${own.name} first.` }];
  if (chosen) groups.push({ id: "none", items: [{ id: NONE, title: "None of these", icon: ICONS.close }] });
  return groups;
}

/**
 * The shortest start of `id`'s hex digits, at least 8, that no other ID in `group` shares, so rows that share a label
 * always read differently. Installation IDs are distinct, so the whole 32 digits always do.
 */
export function distinctStart(id: string, group: readonly string[]): string {
  const hex = (value: string): string => value.replaceAll("-", "");
  const own = hex(id);
  const others = group.filter((other) => other !== id).map(hex);
  let length = 8;
  while (length < own.length && others.some((other) => other.startsWith(own.slice(0, length)))) length += 1;
  return own.slice(0, length);
}

/** Mounts the chooser: picking a row keeps the choice and closes the window. */
export function mountOwnDeviceChooser(context: ViewContext, services: TerminalServices, own: OwnDeviceServices): MountedView {
  // The window and the group heading say what is asked; no paragraph of its own (one component per concept, D158-D162).
  context.setTitle("Where your server runs");
  const pick = (id: string): void => {
    if (id === NONE) own.choose(undefined);
    else if (!own.choose(id) && own.get() !== id) return;
    context.close();
  };
  const list = createGroupedList({
    label: "Devices",
    stage: context.stage,
    onSelect() {},
    onOpen: pick,
    activateOnClick: true,
    wheelSwipe: false,
  });
  context.body.append(list.root);
  const paint = (): void => list.set(ownDeviceGroups(services, own), list.selected);
  paint();
  const off = [services.sessions.onChange(paint), services.inventory.onChange(paint)];
  return { focus: list.focus, dispose() { for (const stop of off) stop(); list.dispose(); } };
}
