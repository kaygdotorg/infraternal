// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's link key: making it, and signing with it. Where it is kept, and every read and write of it, lives in
 * `profile-store.ts` (the `profile` store of `extension-db.ts`); this file re-exports that, so the rest of the extension
 * imports the link key from one place.
 */
import init, { generate_profile_key, profile_context, profile_seed_bytes, sign_profile } from "#extension-signature";
import { extension } from "./browser";
import { deploymentOrigin } from "./channel";
import type { Profile } from "./profile-store";
export { readProfile, saveProfile, type Profile } from "./profile-store";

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

/**
 * Create an extension profile identity on explicit enrollment only, for the server `origin` (the chosen server the
 * request came from). The key is current only while that server stays chosen (`profile-store.ts`, #801).
 */
export async function createProfile(origin: string): Promise<Profile> {
  const server = deploymentOrigin(origin);
  await loadSigner();
  const seed = new Uint8Array(profile_seed_bytes());
  try {
    const publicKey = base64url(generate_profile_key(seed));
    const wrapKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: encoder.encode(publicKey) }, wrapKey, seed);
    return { key: { wrapKey, nonce, ciphertext }, publicKey, origin: server, paused: true };
  } finally {
    seed.fill(0);
  }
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
