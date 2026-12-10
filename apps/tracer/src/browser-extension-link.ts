// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What this device remembers about linking its browser extension (#580, #784).
 *
 * "Connect this browser" (`browser-extension-connect.on-demand.ts`) writes one small record when the extension is
 * linked and removes it on Disconnect. A terminal reads the same record to learn, without asking the extension, whether
 * it may try the extension's route and with which profile id (#784 U7a). The record is a hint, not proof: the extension
 * itself refuses a paused or unlinked profile, and the server refuses a profile it no longer knows.
 */

/** Where this device remembers which browser it linked, and when. */
export const RECORD_KEY = "infraternal.browser-extension";

/** What this device remembers about its link: the extension's profile id, when it linked, and the browser's name. */
export interface LinkRecord { id: string; at: number; browser: string }

/** Reads one JSON object, or nothing. */
const objectOf = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null ? value as Record<string, unknown> : undefined;

/** The link this device remembers, or `undefined` when there is none or it does not parse. */
export function readLinkRecord(storage: Pick<Storage, "getItem">): LinkRecord | undefined {
  try {
    const raw = objectOf(JSON.parse(storage.getItem(RECORD_KEY) ?? "null"));
    return typeof raw?.id === "string" && typeof raw.at === "number" && typeof raw.browser === "string" ? { id: raw.id, at: raw.at, browser: raw.browser } : undefined;
  } catch { return undefined; }
}
