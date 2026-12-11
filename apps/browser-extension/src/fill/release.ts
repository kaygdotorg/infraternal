// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's side of Secrets release (#830 B3): how the fill asks the unlocked infraternal tab for the items that
 * match one origin, and then for one item's values. The protocol is written down in docs/design/secrets-fill-release.md.
 *
 * The extension holds no vault. The signed-in infraternal tab of the chosen server holds the unlocked vaults; it runs
 * the same match policy (`match.ts`) and answers two requests only:
 * - `candidates`: for one HTTPS origin, the items that match it, with no secret values, and a one-time ticket;
 * - `release`: for one origin, one ticket and one item from that ticket's list, that item's user name, password and
 *   current one-time code. The tab's guard (`apps/tracer/src/shell/sections/secrets-fill-guard.ts`) spends the ticket
 *   on first use and refuses it after 60 seconds, for another origin or for an item that was not on its list.
 *
 * This module is the interface the fill flow (`flow.ts`) is written against, plus the checks on every answer: the tab's
 * page is served by the server, which is not trusted (D491), so an answer is read as data with limits, never trusted for
 * its shape. The bridge to the real tab is built after the owner's answers on #830; the test double (`release-double.ts`)
 * stands in for it in tests and in the preview mockup.
 */

/** Where Secrets stands for the fill: no infraternal tab to ask, locked, or ready. */
export type ReleaseStatus = "absent" | "locked" | "ready";

/** One item the tab offers for an origin. No secret value is in it. */
export interface Candidate {
  /** The item's reference in the tab (`vault/item`), opaque to the extension. */
  readonly ref: string;
  /** The item's name as the person wrote it. */
  readonly title: string;
  /** The user name, shown so the person can tell two accounts apart. Empty when the item has none. */
  readonly username: string;
  /** The stored host that matched, and how (`match.ts`). */
  readonly host: string;
  readonly kind: "exact" | "site";
  /** True when the item can give a one-time code. */
  readonly otp: boolean;
}

/**
 * The tab's answer to `candidates`. A ready answer carries the one-time `ticket` that a release for this list must
 * return; it is opaque to the extension.
 */
export type CandidatesAnswer =
  | { readonly status: "absent" | "locked" }
  | { readonly status: "ready"; readonly candidates: readonly Candidate[]; readonly ticket: string };

/** The values of one released item, and the stored addresses the extension checks them against again. */
export interface Released {
  readonly username?: string;
  readonly password?: string;
  /** The code for now, never the setup key. */
  readonly otp?: string;
  readonly urls: readonly string[];
}

/** The tab's answer to `release`. `refused` means it would not release this item for this origin. */
export type ReleaseAnswer =
  | { readonly status: "absent" | "locked" | "refused" }
  | { readonly status: "ready"; readonly item: Released };

/**
 * One release request: one origin, the ticket the tab gave with the list, and one item from that list. There is no form
 * that names two items.
 */
export interface ReleaseRequest {
  readonly origin: string;
  readonly ticket: string;
  readonly ref: string;
}

/** The two requests the unlocked tab answers. Nothing else crosses: no list of vaults, no search, no export. */
export interface SecretsRelease {
  candidates(origin: string): Promise<CandidatesAnswer>;
  release(request: ReleaseRequest): Promise<ReleaseAnswer>;
}

/** The most candidates one answer may carry; more is a broken or hostile tab, and the whole answer is refused. */
export const MAX_CANDIDATES = 50;
/** The longest text field an answer may carry, in UTF-16 units. */
export const MAX_TEXT = 4096;

/** A plain object, or undefined. */
const object = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null && !Array.isArray(value) ? value as Record<string, unknown> : undefined;

/** A string no longer than the limit, or undefined. */
const text = (value: unknown, max = MAX_TEXT): string | undefined =>
  typeof value === "string" && value.length <= max ? value : undefined;

/** Reads a `candidates` answer, or undefined when it is malformed or over the limits. */
export function readCandidates(value: unknown): CandidatesAnswer | undefined {
  const answer = object(value);
  if (answer?.status === "absent" || answer?.status === "locked") return { status: answer.status };
  if (answer?.status !== "ready" || !Array.isArray(answer.candidates) || answer.candidates.length > MAX_CANDIDATES) return undefined;
  const ticket = answer.ticket;
  if (typeof ticket !== "string" || !/^[A-Za-z0-9_-]{16,128}$/u.test(ticket)) return undefined;
  const candidates: Candidate[] = [];
  const seen = new Set<string>();
  for (const raw of answer.candidates) {
    const entry = object(raw);
    const ref = text(entry?.ref, 256);
    const title = text(entry?.title, 512);
    const username = text(entry?.username, 512);
    const host = text(entry?.host, 256);
    const kind = entry?.kind;
    if (!entry || !ref || title === undefined || username === undefined || !host || (kind !== "exact" && kind !== "site") ||
        typeof entry.otp !== "boolean" || seen.has(ref)) return undefined;
    seen.add(ref);
    candidates.push({ ref, title, username, host, kind, otp: entry.otp });
  }
  return { status: "ready", candidates, ticket };
}

/** Reads a `release` answer, or undefined when it is malformed or over the limits. */
export function readRelease(value: unknown): ReleaseAnswer | undefined {
  const answer = object(value);
  if (answer?.status === "absent" || answer?.status === "locked" || answer?.status === "refused") return { status: answer.status };
  const item = object(answer?.item);
  if (answer?.status !== "ready" || !item || !Array.isArray(item.urls) || item.urls.length > 32) return undefined;
  const urls = item.urls.map((url) => text(url, 2048));
  if (urls.some((url) => url === undefined)) return undefined;
  const released: { username?: string; password?: string; otp?: string; urls: string[] } = { urls: urls as string[] };
  for (const key of ["username", "password", "otp"] as const) {
    if (item[key] === undefined) continue;
    const value = text(item[key]);
    if (value === undefined) return undefined;
    released[key] = value;
  }
  if (released.otp !== undefined && !/^\d{6,8}$/u.test(released.otp)) return undefined;
  return { status: "ready", item: released };
}
