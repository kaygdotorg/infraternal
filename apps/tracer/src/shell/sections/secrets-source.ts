// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the Secrets section needs from a data source, and nothing more.
 *
 * The section draws vaults, the items in them and one item's fields. It never talks to a server itself. A source says
 * whether this account has vaults at all (`unavailable` hides the section), lists them, and saves an edit. A real source
 * belongs to the Secrets plugin's client, which does not exist yet: today only the preview build has one
 * (`secrets-preview.ts`), so a production build shows no Secrets section and no fake data (owner rule, #691).
 */

/** One field of an item. A `secret` field is masked until the person reveals it. */
export interface VaultField {
  readonly key: string;
  readonly value: string;
  readonly secret?: boolean;
}

/** One stored item: a sign-in with fields, or a note. `changed` is the words for when it last changed. */
export interface VaultItem {
  readonly id: string;
  readonly name: string;
  readonly kind: "login" | "note";
  readonly changed: string;
  readonly fields: readonly VaultField[];
}

/** A vault and its items. `shared` names who else can open it, when anyone can. */
export interface Vault {
  readonly id: string;
  readonly name: string;
  readonly shared?: string;
  readonly items: readonly VaultItem[];
}

/** Where the source stands. Only `ready` has vaults to show. */
export type VaultSourceStatus = "loading" | "ready" | "unavailable" | "error";

/** The live vaults of the signed-in account, read by the section and refreshed by `onChange`. */
export interface VaultSource {
  status(): VaultSourceStatus;
  vaults(): readonly Vault[];
  /** Tells the caller after any change of status or content; returns the way to stop. */
  onChange(listener: () => void): () => void;
  /** Tries again after an `error`. */
  retry(): void;
  /** Stores new values for an item's fields, in field order. Absent when the account can only read. */
  save?(vaultId: string, itemId: string, values: readonly string[]): Promise<void>;
}

/** The mask drawn in place of a hidden secret: a fixed few dots, so its length tells nothing. */
export const SECRET_MASK = "••••••••";

/** Finds a vault by its id. */
export const vaultById = (source: VaultSource, id: string): Vault | undefined => source.vaults().find((vault) => vault.id === id);

/** Splits an item reference (`vault/item`) and finds both parts. Undefined when either is gone. */
export function itemByRef(source: VaultSource, ref: string): { vault: Vault; item: VaultItem } | undefined {
  const at = ref.indexOf("/");
  if (at < 0) return undefined;
  const vault = vaultById(source, ref.slice(0, at));
  const item = vault?.items.find((candidate) => candidate.id === ref.slice(at + 1));
  return vault && item ? { vault, item } : undefined;
}
