// SPDX-License-Identifier: AGPL-3.0-only
/** Keep the profile key and its paused state in extension-owned storage. */
import init, { generate_profile_key, profile_context, profile_seed_bytes, sign_profile } from "#extension-signature";
import { extension } from "./browser";

/** The two private seeds stay sealed at rest under an extension-owned Web Crypto key. */
interface SealedSeed {
  readonly wrapKey: CryptoKey;
  readonly nonce: Uint8Array<ArrayBuffer>;
  readonly ciphertext: ArrayBuffer;
}

/** A signing key that can prove possession without giving the product tab private material. */
export interface Profile {
  readonly key: SealedSeed;
  readonly publicKey: string;
  readonly id?: string;
  readonly paused: boolean;
}

/** Encode the proof transcript and the public-key binding for sealed seeds. */
const encoder = new TextEncoder();

/** Keep only the initialized public code between operations. */
let ready: Promise<unknown> | undefined;

/** Load the bundled WASM on first use. A failed load can be retried. */
function loadSigner(): Promise<unknown> {
  return ready ??= init({ module_or_path: new URL(extension.runtime.getURL("signature-core_bg.wasm")) })
    .catch((error: unknown) => { ready = undefined; throw error; });
}

/** Encode raw public keys and proofs with the URL-safe alphabet used by the admission API. */
export function base64url(bytes: Uint8Array): string {
  return btoa(String.fromCharCode(...bytes))
    .replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** Create an extension profile identity on explicit enrollment only. */
export async function createProfile(): Promise<Profile> {
  await loadSigner();
  const seed = new Uint8Array(profile_seed_bytes());
  try {
    const publicKey = base64url(generate_profile_key(seed));
    const wrapKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: encoder.encode(publicKey) }, wrapKey, seed);
    return { key: { wrapKey, nonce, ciphertext }, publicKey, paused: true };
  } finally {
    seed.fill(0);
  }
}

/** Await committed writes and close each database handle before the worker goes idle. */
async function transaction<T>(
  mode: IDBTransactionMode,
  request: (store: IDBObjectStore) => IDBRequest<T>,
  signal?: AbortSignal,
): Promise<T> {
  const db = await new Promise<IDBDatabase>((resolve, reject) => {
    const opening = indexedDB.open("infraternal-browser-peer-composite", 1);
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
export async function sign(profile: Profile, origin: string, action: "redeem" | "pin" | "lease", ticket: string, body: string): Promise<string> {
  await loadSigner();
  const { wrapKey, nonce, ciphertext } = profile.key;
  const seed = new Uint8Array(await crypto.subtle.decrypt({
    name: "AES-GCM", iv: nonce, additionalData: encoder.encode(profile.publicKey),
  }, wrapKey, ciphertext));
  try {
    const message = encoder.encode(JSON.stringify([profile_context(), origin, action, ticket, body]));
    return base64url(sign_profile(seed, message));
  } finally {
    seed.fill(0);
  }
}
