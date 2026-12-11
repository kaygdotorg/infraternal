// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Where the extension's link key (`Profile`) is kept: the `profile` store of the extension's own database
 * (`extension-db.ts`), under `PROFILE_KEY` (#801, #830, docs/design/extension-auth.md Appendix C).
 *
 * This file holds only the storage, apart from the signer in `profile.ts`, so its tests load no WebAssembly and need
 * no module mock. `profile.ts` re-exports everything here; the rest of the extension imports from there.
 *
 * Invariants (#801, Neon):
 * - A link key belongs to the one server that was chosen when it was made (`Profile.origin`). A key is current only
 *   while the chosen server (the `settings` store, `deployment-store.ts`) is that same origin; otherwise, or with no
 *   server chosen, `readProfile` answers "none". It reads both in one transaction, so it never pairs a choice with a
 *   key from another moment.
 * - A read never deletes: a key for another server stays stored until a write replaces or removes it. Changing the
 *   chosen server removes the key in the same transaction as the change (`deployment-store.ts`).
 * - Migration fails closed: a key stored by an older version has no `origin`, so it reads as "none" and the person
 *   pairs the extension once more. Guessing its server from today's choice could hand one server's key to another,
 *   which is the bug this rule closes.
 */
import { deploymentOrigin } from "./channel";
import { CHOICE_KEY, PROFILE_KEY, transaction, transactionAcross } from "./extension-db";

/** The two private seeds stay sealed at rest under an extension-owned Web Crypto key. */
export interface SealedSeed {
  readonly wrapKey: CryptoKey;
  readonly nonce: Uint8Array<ArrayBuffer>;
  readonly ciphertext: ArrayBuffer;
}

/** A signing key that can prove possession without giving the product tab private material. */
export interface Profile {
  readonly key: SealedSeed;
  readonly publicKey: string;
  /**
   * The server this key was made for: its exact origin as `deploymentOrigin` writes it, the same string the chosen
   * server is stored as. The key is current only while that server is chosen.
   */
  readonly origin: string;
  readonly id?: string;
  readonly paused: boolean;
}

/**
 * The chosen origin as stored, or undefined when none is chosen or the stored value is damaged. Uses the chosen-server
 * module's own normaliser, so a value it would refuse as a choice never makes a key current either.
 */
function chosenOrigin(stored: unknown): string | undefined {
  if (typeof stored !== "string") return undefined;
  try { return deploymentOrigin(stored); } catch { return undefined; }
}

/**
 * The link key made for the server chosen now, or undefined when there is none, it was made for another server, or it
 * predates this rule (no `origin`). Restores the key after a background context has been discarded.
 *
 * Read-only: a key that does not count stays stored. Rejects when the database will not open; callers never take that
 * as "no key" to write fresh state over the store (Appendix C).
 */
export async function readProfile(): Promise<Profile | undefined> {
  let chosen: unknown;
  const stored = await transactionAcross<unknown>(["settings", "profile"], "readonly", (tx) => {
    const choice = tx.objectStore("settings").get(CHOICE_KEY);
    choice.onsuccess = () => { chosen = choice.result; };
    return tx.objectStore("profile").get(PROFILE_KEY);
  });
  const origin = chosenOrigin(chosen);
  if (origin === undefined || typeof stored !== "object" || stored === null) return undefined;
  const profile = stored as Partial<Profile>;
  return profile.origin === origin ? stored as Profile : undefined;
}

/**
 * Commit pause, resume, enrollment or sign-out before acknowledging a control action. Writes the key as given: a key
 * written for a server that is no longer chosen is stored but never read back as current (`readProfile`).
 */
export async function saveProfile(profile?: Profile, signal?: AbortSignal): Promise<void> {
  if (profile) await transaction("profile", "readwrite", (store) => store.put(profile, PROFILE_KEY), signal);
  else await transaction("profile", "readwrite", (store) => store.delete(PROFILE_KEY), signal);
}
