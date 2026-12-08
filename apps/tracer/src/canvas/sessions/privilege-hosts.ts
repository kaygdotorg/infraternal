// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Which hosts are offered "Allow full access" (#824, D274, D376). It is small and synchronous so the Console list and the
 * palette can decide without loading the upgrade's own code, which comes with the window that runs it.
 */
import type { HostEntry } from "./adapter";

/**
 * True for a connected Linux host whose infraternal agent runs rootless, when this account manages hosts. The server checks
 * all of it again (and more) before anything happens; this only keeps the action away from where it could never work: a host
 * that already has full access, a Mac (its agent stays rootless by design), a phone, the server's own embedded host, an
 * offline host or one being removed.
 */
export function canRaise(host: HostEntry | undefined, canManage: boolean): boolean {
  return Boolean(canManage && host && host.id !== "embedded" && !host.state && !host.device && host.mode === "rootless" && host.os !== "apple" && host.online !== false);
}
