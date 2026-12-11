// SPDX-License-Identifier: AGPL-3.0-only
/** Console targets carry the admitted host identity so duplicate machine names never misroute a terminal. */
import { isCanonicalUuid } from "../../identifiers";
import type { WindowRoute, WindowTarget } from "../registry";
import type { ListItem } from "../../../../../packages/ui/src/grouped-list";
import type { HostEntry } from "../../canvas/sessions/adapter";
import { ICONS } from "../../../../../packages/ui/src/icons";

/** Whether an ID is the coordinator itself or a known shape for an admitted host ID. */
export const isConsoleHostId = (id: string): boolean => id === "embedded" || isCanonicalUuid(id);

/** The complete identity of an existing shell. */
export interface TerminalIdentity {
  readonly hostId: string;
  readonly sessionId: string;
}

/** Reads a shell identity from the combined opaque reference. */
export function terminalIdentity(ref: string): TerminalIdentity | undefined {
  const [hostId, sessionId, ...extra] = ref.split("/");
  if (!hostId || !isConsoleHostId(hostId) || !isCanonicalUuid(sessionId) || extra.length) return undefined;
  return { hostId, sessionId };
}

/** The Console session list. */
export const consoleTarget: WindowTarget = { section: "console", kind: "inventory", ref: "" };

/** The stable target of an existing shell. */
export const terminalTarget = (hostId: string, sessionId: string): WindowTarget =>
  ({ section: "console", kind: "terminal", ref: `${hostId}/${sessionId}` });

/** A per-click request, kept only until the server returns the session UUID. */
export const newTerminalTarget = (hostId: string): WindowTarget =>
  ({ section: "console", kind: "new-terminal", ref: hostId });

/** Terminal URLs carry the host and session pair as one encoded segment. */
export const terminalRoute: WindowRoute = {
  format: (ref) => ["terminal", ref],
  parse: (parts) => parts.length === 2 && parts[0] === "terminal" && terminalIdentity(parts[1] ?? "") ? parts[1] : undefined,
};

/**
 * The "New terminal" row of a device in the Console list (#893, D422, D491). It is dimmed, with the reason as its detail,
 * while the device can't open private terminals yet or this browser can't open terminals on it yet: a new window could
 * only be refused again. A passing failure ("Still trying") keeps it enabled, since the next try may work.
 */
export function newTerminalItem(host: HostEntry): ListItem {
  const item: ListItem = { id: `new:${host.id}`, title: "New terminal", icon: ICONS.plus };
  if (host.privatePath === "not-yet") return { ...item, disabled: true, detail: "Can't open private terminals yet" };
  if (host.privatePath === "unverified") return { ...item, disabled: true, detail: "Can't open terminals in this browser yet" };
  return item;
}
