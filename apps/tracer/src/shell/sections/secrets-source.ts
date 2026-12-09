// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the Secrets section needs from a data source, and nothing more.
 *
 * The section draws vaults, the items in them and one item's fields. It never talks to a server itself. A source says
 * whether this account has vaults at all (`unavailable` hides the section), lists them, and saves an edit. A real source
 * belongs to the Secrets plugin's client, which does not exist yet: today only the preview build has one
 * (`secrets-preview.ts`), so a production build shows no Secrets section and no fake data (owner rule, #691).
 *
 * A field is one of the nine types of D455 (`packages/ui/src/item-field-types.ts`): any item can carry any of them, in the
 * order the person chose.
 */
import type { ItemField } from "../../../../../packages/ui/src/item-field-types";

/** One field of an item: its id, name, type and value. A `hidden` field is masked until the person reveals it. */
export type VaultField = ItemField;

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

/**
 * Where the source stands. Only `ready` has vaults to show. `locked` means the account has Secrets but this device holds no
 * key for them right now: after a reload, a restart or the idle lock (#830 S7). `unlock` asks for the passkey tap that brings
 * the key back; the vaults stay unlisted until then, because their names are encrypted too.
 */
export type VaultSourceStatus = "loading" | "locked" | "ready" | "unavailable" | "error";

/** The live vaults of the signed-in account, read by the section and refreshed by `onChange`. */
export interface VaultSource {
  status(): VaultSourceStatus;
  vaults(): readonly Vault[];
  /** Tells the caller after any change of status or content; returns the way to stop. */
  onChange(listener: () => void): () => void;
  /** Tries again after an `error`. */
  retry(): void;
  /**
   * Stores an item's fields as they are now: their order, names, types and values, added ones included and deleted ones gone.
   * `name` is the item's new name when the person changed it in Edit (D495); absent keeps the name it has. Absent when the
   * account can only read. A rejected promise means nothing changed.
   */
  save?(vaultId: string, itemId: string, fields: readonly VaultField[], name?: string): Promise<void>;
  /** Asks for the passkey tap that unlocks Secrets on this device. Resolves once the source is `ready`; rejects when the person cancels. */
  unlock?(): Promise<void>;
  /** Makes an empty personal vault with this name and resolves with its id. Absent when the account cannot make vaults. */
  createVault?(name: string): Promise<string>;
  /**
   * Stores a new item in a vault and resolves with its id. The section passes the item as the person filled it in; the source
   * stamps `changed`. Absent when the vault is read-only.
   */
  createItem?(vaultId: string, item: Omit<VaultItem, "id" | "changed">): Promise<string>;
}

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
