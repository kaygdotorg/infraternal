// SPDX-License-Identifier: AGPL-3.0-only
/**
 * What the Secrets section needs from a data source, and nothing more.
 *
 * The section draws vaults, the items in them and one item's fields. It never talks to a server itself. A source says
 * whether this account has vaults at all (`unavailable` hides the section), lists them, and saves an edit. The real source
 * is `secrets-vault-source.ts`, over the vault module and a transport; the preview build has invented vaults
 * (`secrets-preview.ts`). A build or server that cannot keep vaults shows no Secrets section and no fake data (owner rule, #691).
 *
 * The real source keeps secret values (hidden fields, one-time-code setup keys) out of its lists: such a field's `value` is
 * empty there, and {@link VaultSource.reveal} reads the one value when the section shows, copies or edits it.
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

/**
 * A vault and its items. `shared` names who else can open it, when anyone can. `problem` says why a vault the account lists
 * is kept closed (it has no items then, and nothing can be written to it).
 */
export interface Vault {
  readonly id: string;
  readonly name: string;
  readonly shared?: string;
  readonly problem?: string;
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
   * Why vaults cannot be made here yet, in the person's words, when `createVault` is absent for a reason they should know
   * (#830: the tab cannot sign a create yet). The section shows it where New vault would be. Absent otherwise.
   */
  readonly createOff?: string;
  /**
   * Stores a new item in a vault and resolves with its id. The section passes the item as the person filled it in; the source
   * stamps `changed`. Absent when the vault is read-only.
   */
  createItem?(vaultId: string, item: Omit<VaultItem, "id" | "changed">): Promise<string>;
  /**
   * One field's stored value, for a source whose lists leave secret values out. The section calls it only for the item on
   * screen, when it draws, copies or edits a secret field. Absent when the lists already carry every value.
   */
  reveal?(vaultId: string, itemId: string, fieldId: string): string;
}

/**
 * Why New vault is gone from the page until the tab can sign creates (#830): since S2 a host makes a vault only on the
 * account's signed create statement, which the tab cannot sign yet (S3, S4). The words are the person's (COPY rules); a
 * source that cannot make vaults for this reason says it as {@link VaultSource.createOff}.
 */
export const CREATE_OFF = "Creating vaults is turned off until this build is finished.";

/** A refusal whose message is written for the person (COPY rules) and may stand in a toast as it is. */
export class SecretsMessage extends Error {
  /** A refusal that says `message` to the person. */
  constructor(message: string) { super(message); this.name = "SecretsMessage"; }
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
