// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The mockup's invented world for "Move to a new address" (D478, #784): the two addresses, who still uses the old one,
 * and the words the owner's page and the browser screens share. Nothing here is real and a production build never imports
 * this file (`__CLUSTERS_PREVIEW__` is false there, so the import is cut). The roster is held in memory, so the pages
 * can be tried without a server: a person, browser or machine "moves" only when the preview says so.
 */

/** The address the invented server answers on today. Always an example name. */
export const OLD_ADDRESS = "ssh.example.org";

/** The address the page suggests while the field is empty. */
export const SUGGESTED_ADDRESS = "infra.example.org";

/** A hosted name lives under this suffix and needs no DNS proof (hosted-instances §6.5). */
export const HOSTED_SUFFIX = ".my.infraternal.cloud";

/** One of the three kinds of thing that can still point at the old address. */
export type Mover = "People" | "Browsers" | "Machines";

/** One person, browser or machine, and whether it has moved. */
export interface Moved {
  readonly kind: Mover;
  readonly name: string;
  /** The words shown while it has not moved. */
  readonly waiting: string;
  /** The words shown once it has moved. */
  readonly done: string;
  readonly moved: boolean;
}

/** The invented roster when the move window opens: some already moved, some not. Order is the order of the list. */
export const ROSTER: readonly Moved[] = [
  { kind: "People", name: "Ana", waiting: "No new passkey yet", done: "New passkey made", moved: true },
  { kind: "People", name: "Ben", waiting: "No new passkey yet", done: "New passkey made", moved: true },
  { kind: "People", name: "Chidi", waiting: "No new passkey yet", done: "New passkey made", moved: false },
  { kind: "People", name: "Dara", waiting: "No new passkey yet", done: "New passkey made", moved: false },
  { kind: "Browsers", name: "Ana · Firefox on Linux", waiting: "Has not opened the old address", done: "Moved", moved: true },
  { kind: "Browsers", name: "Ana · Safari on iPhone", waiting: "Has not opened the old address", done: "Moved", moved: true },
  { kind: "Browsers", name: "Ben · Chrome on macOS", waiting: "Has not opened the old address", done: "Moved", moved: true },
  { kind: "Browsers", name: "Chidi · Chrome on Windows", waiting: "Has not opened the old address", done: "Moved", moved: false },
  { kind: "Browsers", name: "Dara · Safari on iPad", waiting: "Has not opened the old address", done: "Moved", moved: false },
  { kind: "Machines", name: "build-01", waiting: "Still uses the old address", done: "Uses the new address", moved: true },
  { kind: "Machines", name: "laptop-ana", waiting: "Offline since Dec 5", done: "Uses the new address", moved: false },
];

/** The same roster with everyone moved: the state where the owner can end the window with nothing to lose. */
export const ROSTER_ALL_MOVED: readonly Moved[] = ROSTER.map((row) => ({ ...row, moved: true }));

/** True when `address` is a name under the hosted suffix, so the DNS proof is skipped. */
export function isHosted(address: string): boolean {
  return address.endsWith(HOSTED_SUFFIX) && address.length > HOSTED_SUFFIX.length;
}

/** The pattern a typed address must match: a host name with at least one dot, lowercase letters, digits and hyphens. */
export const ADDRESS_PATTERN = /^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$/;

/** What a refusal of the typed address says. */
export const ADDRESS_RULE = "Use a name such as infra.example.org: letters, digits, hyphens and dots.";

/** The proof the owner adds to DNS for a custom domain (invented value). */
export function dnsProof(address: string): string {
  return `_infraternal-move.${address} TXT "move-7f3a9c41d2"`;
}

/** The rows that are not moved, grouped in the order People, Browsers, Machines. */
export function waiting(roster: readonly Moved[]): Moved[] {
  return roster.filter((row) => !row.moved);
}

/** How many of one kind have moved, as the pair the progress lines print. */
export function progress(roster: readonly Moved[], kind: Mover): { moved: number; total: number } {
  const rows = roster.filter((row) => row.kind === kind);
  return { moved: rows.filter((row) => row.moved).length, total: rows.length };
}
