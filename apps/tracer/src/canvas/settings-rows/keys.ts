// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The person's API keys as a Settings list (D343, D370): what the server lists, sorted into the fixed groups, in plain words.
 *
 * D370 fixes the groups: **Join keys**, **Sign-in keys** and **Ended** (collapsed). What the product can honestly fill today:
 * - *Join keys* are keys holding the `hosts:join` scope. The server cannot make one yet (D370's model waits on the roster
 *   decisions), so the group stays hidden until one exists. The test is the scope, so it appears by itself later.
 * - *Sign-in keys* are every other active key (made by `infraternal sign-in`, an AI tool, a script).
 * - *Ended* needs the server to list revoked and expired keys. It lists active ones only, so the group is hidden for now.
 * A group with no rows is never drawn (TASTE: no empty room, no invented chrome).
 *
 * This module is pure: no DOM, no network. `body.on-demand.ts` draws it; `product-source.ts` connects it to the server.
 */
import type { ApiKeyRow } from "../../auth";

/** The join permission (D342, D370). A key holding it is a join key. */
export const JOIN_SCOPE = "hosts:join";

/** What the Settings list does with keys: read them and revoke one. Rejections carry a sentence fit to show the person. */
export interface KeysSource {
  /** The person's keys in the fixed groups, empty groups left out. */
  list(): Promise<KeyGroup[]>;
  revoke(id: string): Promise<void>;
}

/** One key, ready to draw. */
export interface KeyRow {
  id: string;
  /** The name the key was made under (the device or tool that asked for it). */
  name: string;
  /** Short, readable access words, such as "see hosts" (see `scopeWords`). */
  access: string;
  /** When the key stops working, in words relative to `now`, such as "in 28 days" or "never". */
  ends: string;
  /** True when the key holds the join scope. */
  join: boolean;
}

/** The fixed groups of D370, in order, with the rows of each. Empty groups are left out. */
export interface KeyGroup { id: "join" | "sign-in" | "ended"; title: string; rows: KeyRow[] }

/** Plain words for the scopes the server grants today. An unknown scope is shown as it is: it is still true. */
const SCOPE_WORDS: Readonly<Record<string, string>> = {
  "hosts:read": "see hosts",
  "hosts:write": "change hosts",
  "hosts:join": "join machines",
  "sessions:read": "see sessions",
  "status:read": "see status",
  "terminal:connect": "open terminals",
  "keys:read": "see keys",
  "keys:write": "revoke keys",
  "settings:read": "see settings",
  "settings:write": "change settings",
  "actions:dry-run": "preview actions",
  admin: "everything",
};

/** "see hosts, open terminals" for `["hosts:read", "terminal:connect"]`; "nothing" for no scope. */
export function scopeWords(scopes: readonly string[]): string {
  if (!scopes.length) return "nothing";
  return scopes.map((s) => SCOPE_WORDS[s] ?? s).join(", ");
}

/** Seconds in a day. */
const DAY = 86_400;

/**
 * When a key ends, in short words. `endsAt` and `now` are Unix seconds. A key with no end at all reads "never" (D383);
 * the server's own deadline is always set, so a far-future date (more than 20 years) is the "never" case.
 */
export function endsIn(endsAt: number, now: number): string {
  const left = endsAt - now;
  if (left > 20 * 365 * DAY) return "never";
  if (left <= 0) return "now";
  if (left < 3600) return "in under an hour";
  if (left < DAY) { const h = Math.round(left / 3600); return `in ${h} ${h === 1 ? "hour" : "hours"}`; }
  const d = Math.round(left / DAY);
  return `in ${d} ${d === 1 ? "day" : "days"}`;
}

/** Turns the server's keys into the fixed groups, in the server's order inside each group. */
export function groupKeys(keys: readonly ApiKeyRow[], now: number): KeyGroup[] {
  const rows: KeyRow[] = keys.map((k) => ({
    id: k.id,
    name: k.device || "Unnamed key",
    access: scopeWords(k.scopes),
    ends: endsIn(k.endsAt, now),
    join: k.scopes.includes(JOIN_SCOPE),
  }));
  const groups: KeyGroup[] = [
    { id: "join", title: "Join keys", rows: rows.filter((r) => r.join) },
    { id: "sign-in", title: "Sign-in keys", rows: rows.filter((r) => !r.join) },
  ];
  return groups.filter((g) => g.rows.length > 0);
}
