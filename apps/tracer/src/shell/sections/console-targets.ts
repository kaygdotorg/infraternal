// SPDX-License-Identifier: AGPL-3.0-only
/** Console targets carry the admitted host identity so duplicate machine names never misroute a terminal. */
import { isCanonicalUuid } from "../../identifiers";
import type { WindowRoute, WindowTarget } from "../registry";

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
