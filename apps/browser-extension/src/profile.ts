// SPDX-License-Identifier: AGPL-3.0-only
/** Keep the profile key and its paused state in extension-owned storage. */

/** A signing key that can prove possession without giving the product tab private material. */
export interface Profile {
  readonly key: CryptoKeyPair;
  readonly publicKey: string;
  readonly id?: string;
  readonly paused: boolean;
}

/** Encode raw public keys and proofs with the URL-safe alphabet used by the admission API. */
export function base64url(bytes: ArrayBuffer): string {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** Create an extension profile identity on explicit enrollment only. */
export async function createProfile(): Promise<Profile> {
  const key = await crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
  return { key, publicKey: base64url(await crypto.subtle.exportKey("raw", key.publicKey)), paused: true };
}

/** Await committed writes and close each database handle before the worker goes idle. */
async function transaction<T>(
  mode: IDBTransactionMode,
  request: (store: IDBObjectStore) => IDBRequest<T>,
  signal?: AbortSignal,
): Promise<T> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const opening = indexedDB.open("infraternal-browser-peer", 1);
    opening.onupgradeneeded = () => opening.result.createObjectStore("profile");
    opening.onsuccess = () => resolve(opening.result);
    opening.onerror = () => reject(opening.error);
  });
  try {
    signal?.throwIfAborted();
    return await new Promise<T>((resolve, reject) => {
      const tx = db.transaction("profile", mode);
      const operation = request(tx.objectStore("profile"));
      const abort = () => {
        // A completed transaction is final. Its completion callback removes this listener.
        try { tx.abort(); } catch { /* already finished */ }
      };
      signal?.addEventListener("abort", abort, { once: true });
      tx.oncomplete = () => {
        signal?.removeEventListener("abort", abort);
        resolve(operation.result);
      };
      tx.onabort = () => {
        signal?.removeEventListener("abort", abort);
        reject(tx.error ?? signal?.reason);
      };
    });
  } finally {
    db.close();
  }
}

/** Restore the saved account profile after a background context has been discarded. */
export function readProfile(): Promise<Profile | undefined> {
  return transaction("readonly", (store) => store.get("current"));
}

/** Commit pause, resume, enrollment or sign-out before acknowledging a control action. */
export async function saveProfile(profile?: Profile, signal?: AbortSignal): Promise<void> {
  if (profile) await transaction("readwrite", (store) => store.put(profile, "current"), signal);
  else await transaction("readwrite", (store) => store.delete("current"), signal);
}

/** Bind the action, deployment, single-use ticket and exact request body to the installation key. */
export async function sign(profile: Profile, origin: string, action: "redeem" | "lease", ticket: string, body: string): Promise<string> {
  const message = new TextEncoder().encode(JSON.stringify([
    "infraternal.browser-extension.v1", origin, action, ticket, body,
  ]));
  return base64url(await crypto.subtle.sign("Ed25519", profile.key.privateKey, message));
}
