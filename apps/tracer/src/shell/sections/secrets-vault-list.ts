// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Where the web app learns which vaults the account has (#830): one seam, {@link VaultListSource}, with one implementation.
 *
 * STOPGAP, pending the owner's answer to Q-C on kayg/infraternal#830 (where the vault list lives). Until then the list is
 * what the storing hosts say they keep: {@link createOwnerListSource} pages through `secrets.vault.owner_list` on every host
 * of the account whose Secrets role is on. If the answer is another home (for example a list sealed under the account key),
 * only this file changes: the source (`secrets-vault-source.ts`) asks this seam and nothing else for the list.
 *
 * What the stopgap gives away. A host's list is not signed by any device of the account, so the host (or the server relaying
 * its answer) can leave a vault out, and the page then shows one vault fewer without saying so. It cannot do more than that:
 * a vault's name is sealed inside its file, its wrap opens only under the account key (so a vault no device made does not
 * open), a write needs the vault's write proof (D495 Q6), and an older file than this device has seen is refused
 * (`secrets-pins.ts`). It also learns how many vaults there are, their ids, sizes and generations. These are the points to
 * add to Q-C.
 *
 * Which host stores a new vault is not designed yet (it waits on the owner's questions about device-signed role changes and
 * the list's home): with one storing host it is that host, and with more the source refuses (see
 * {@link VaultListSource.storageHost}).
 */
import { SecretsMessage } from "./secrets-source";
import type { SecretsTransport } from "./secrets-transport";

/** One vault the list names, with what its storing host says of it. */
export interface ListedVault {
  /** Opaque vault id. */
  readonly vault_id: string;
  /** The host that stores the vault's file. */
  readonly host_id: string;
  /** The generation the host says it holds. */
  readonly generation: number;
  /** The vault key wrap as JSON text, or null when the host has none (the vault then cannot open here). */
  readonly wrap: string | null;
  /**
   * The vault's write key as its storing device reports it, or null when it reports none: the short form (lowercase hex
   * SHA-256) from a list, the full key (base64url) after a head. Only the module compares it, when it opens the vault.
   */
  readonly write_key: string | null;
  /**
   * True when more than one storing host lists this vault id. Which copy is the real one cannot be told from the list, so the
   * vault stays closed and is never written until multi-host storage has a design (Q-S4a on #830); the entry then names the
   * first host that listed it, only so the page can show it once.
   */
  readonly onSeveralHosts?: true;
}

/** The account's vault list, wherever it lives. Every method rejects when it cannot answer. */
export interface VaultListSource {
  /** True only when a host that stores vaults answers: false hides the Secrets section. Never guesses. */
  available(): Promise<boolean>;
  /** Every vault the list names. */
  list(): Promise<readonly ListedVault[]>;
  /**
   * The host a new vault is stored on: the one storing host. Rejects with a {@link SecretsMessage} when there is none, or when
   * there are several (choosing among them is not built, see {@link CHOOSE_HOST}).
   */
  storageHost(): Promise<string>;
  /** Records a vault whose first file is already stored; resolves once the list names it. */
  added(vault: ListedVault): Promise<void>;
}

/** The refusal when no host of the account keeps Secrets. */
export const NO_STORAGE = "Turn on Secrets storage on a device first.";
/**
 * The refusal when more than one host could store a new vault. Choosing one is not built: it waits on the owner's questions
 * about device-signed role changes and the list's home (P1-2 on #830), so the source refuses rather than guess.
 */
export const CHOOSE_HOST = "More than one device stores Secrets. Choosing a device for a new vault isn’t available yet.";

/** Most pages one host's list may take: a guard against a host that never says it is done. */
const MAX_LIST_PAGES = 1024;

/**
 * The stopgap list (see the module doc): what the account's storing hosts keep. `hosts` lists the account's hosts in the order
 * a new vault should prefer them.
 */
export function createOwnerListSource(transport: SecretsTransport, hosts: () => readonly string[]): VaultListSource {
  /** The hosts whose Secrets role is on, asked again each time: a host that does not answer is left out. */
  const storing = async (): Promise<string[]> => {
    const all = [...hosts()];
    const answers = await Promise.all(all.map((host) => transport.roleEnabled(host).catch(() => false)));
    return all.filter((_, index) => answers[index]);
  };
  return {
    available: async () => (await storing()).length > 0,
    async list() {
      const found: ListedVault[] = [];
      /** Where each vault id first appeared in `found`, so a second host listing it marks that entry instead of adding one. */
      const at = new Map<string, number>();
      for (const host of await storing()) {
        let after: string | undefined;
        for (let page = 0; ; page += 1) {
          if (page >= MAX_LIST_PAGES) throw new Error("the device's list has more pages than it may");
          const reply = await transport.list(host, after);
          for (const entry of reply.vaults) {
            const earlier = at.get(entry.vault_id);
            // Another host lists the same vault: never pick a winner (a replayed copy would take the writes, a bad one would
            // close the real vault). The one entry is marked and the source keeps it closed.
            if (earlier !== undefined) {
              if (found[earlier]!.host_id !== host) found[earlier] = { ...found[earlier]!, onSeveralHosts: true };
              continue;
            }
            at.set(entry.vault_id, found.length);
            found.push({ vault_id: entry.vault_id, host_id: host, generation: entry.generation, wrap: entry.wrap, write_key: entry.write_key_sha256 });
          }
          if (reply.next === null) break;
          after = reply.next;
        }
      }
      return found;
    },
    async storageHost() {
      const found = await storing();
      if (!found.length) throw new SecretsMessage(NO_STORAGE);
      // Never the first of several: which host keeps a vault is the owner's call, and a guess would put it somewhere unasked.
      if (found.length > 1) throw new SecretsMessage(CHOOSE_HOST);
      return found[0]!;
    },
    // The host lists a vault as soon as its first file is stored: nothing more to record.
    added: async () => {},
  };
}
