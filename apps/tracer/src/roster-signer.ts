// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The person's roster signer seed: its per-passkey wraps, and the PRF input that opens them only
 * inside a ceremony (#801 U5, D449, D504; owner Q5 (c); #926 P2-1, kayg 2026-12-12 21:40; orch
 * salt separation, #926 r3 paper review).
 *
 * Each person has one random 64-byte seed for their composite roster signing key. It is made in
 * this browser and leaves it only wrapped under one passkey's PRF output, so the server keeps
 * envelopes it can never open (`wraps` kind `roster_signer`, one per passkey, saved with
 * `roster-signer-save`):
 *
 * ```text
 * sealed  = salt [32] | nonce [12] | AES-256-GCM(seed [64]) | tag [16]      (124 bytes)
 * input   = SHA-256("infraternal/roster/signer-prf/v1" | 0x00 | salt [32] | account [16] | credential ID)
 * key     = HKDF-SHA-256(the passkey's PRF output for input, salt, info = context)
 * aad     = context = "infraternal/roster/signer-wrap/v2|" + user ID + "|" + credential ID (base64url)
 * ```
 *
 * In `input`, `account` is the 16 bytes of the account's UUID and the credential ID is the raw
 * bytes, last, so the encoding needs no lengths. The salt is drawn here, at random, when a wrap is
 * first sealed; the server never supplies one, it only stores the sealed bytes. The context names
 * the account and the passkey, so a wrap copied to another passkey or account never opens. Both
 * labels are registered in contracts/u5-roles.md §7.
 *
 * **Why its own input.** The wrap is sealed under the passkey's answer to {@link signerPrfInput},
 * never to the input that opens the account key at sign-in (#926 P2-1). That one, the "vault"
 * input, is today the server's random `prf_input` stored with each passkey's account-key wrap; it
 * is not yet derived as `SHA-256("vault" | ...)`, and changing it belongs to Secrets, not here. The
 * signer input is domain separated by its label, and bound to the wrap's salt, the account and the
 * credential, so no server choice of vault input can equal it; a wrap whose salt or input equals the
 * credential's vault input anyway is refused ({@link collidesWithVaultInput}).
 *
 * **When it opens.** A routine sign-in asks the passkey only for the vault input, so it can never
 * open the seed: the seed is opened only inside a ceremony that already asks the person to
 * authenticate (the owner's setup, adding a passkey, and approving a device once the tab signs
 * approvals; kayg 2026-12-12 21:40, D504), used there, and wiped before the ceremony ends. No copy
 * outlives its ceremony, so nothing in a signed-in page's memory can sign a roster change. The
 * signer WebAssembly (`packages/browser-signer`) is loaded and a signer made from the seed only when
 * something is signed (`roster-genesis.on-demand.ts`).
 */

/** HKDF info and AES-GCM data label (`infraternal_roster::ceremony::SIGNER_WRAP_LABEL`). v2: sealed under the {@link signerPrfInput} output. */
export const SIGNER_WRAP_LABEL = "infraternal/roster/signer-wrap/v2";

/**
 * The domain label that starts every signer PRF input (`infraternal_roster::ceremony::SIGNER_PRF_LABEL`):
 * the "signer" side of the separation from the account key's input (module docs).
 */
export const SIGNER_PRF_LABEL = "infraternal/roster/signer-prf/v1";

/** Seed size: 32 bytes for the ML-DSA-65 half, 32 for the Ed25519 half (D434). */
export const SIGNER_SEED_BYTES = 64;

/** Salt size, fresh per wrap: the HKDF salt and the salt in the PRF input. */
export const SIGNER_SALT_BYTES = 32;

/** AES-GCM nonce size. */
const NONCE_BYTES = 12;

/** Sealed size (`SEALED_SIGNER_BYTES` in crates/infraternal-server/src/auth/roster_genesis.rs). */
export const SEALED_SIGNER_BYTES = SIGNER_SALT_BYTES + NONCE_BYTES + SIGNER_SEED_BYTES + 16;

/** The `wraps` kind the server keeps signer wraps under. */
export const SIGNER_KIND = "roster_signer";

/** The HKDF info and AES-GCM additional data for `userId`'s passkey `keyId` (base64url). */
function context(userId: string, keyId: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(`${SIGNER_WRAP_LABEL}|${userId}|${keyId}`);
}

/** The 16 bytes of a canonical UUID. */
function uuidBytes(userId: string): Uint8Array {
  const hex = userId.replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/.test(hex)) throw new Error("account id is not a UUID");
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

/** The raw bytes of a base64url credential ID. */
function credentialBytes(keyId: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(keyId)) throw new Error("credential id is not base64url");
  const binary = atob(keyId.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - (keyId.length % 4)) % 4));
  return Uint8Array.from(binary, (char) => char.charCodeAt(0));
}

/** A fresh random salt for a new wrap (module docs). Drawn here, never taken from the server. */
export function newSignerSalt(): Uint8Array<ArrayBuffer> {
  return crypto.getRandomValues(new Uint8Array(SIGNER_SALT_BYTES));
}

/** The salt a sealed wrap was made with: its first {@link SIGNER_SALT_BYTES} bytes. */
export function signerSaltOf(sealed: Uint8Array): Uint8Array<ArrayBuffer> {
  if (sealed.length !== SEALED_SIGNER_BYTES) throw new Error("roster signer wrap has the wrong size");
  return sealed.slice(0, SIGNER_SALT_BYTES);
}

/**
 * The PRF input a ceremony asks passkey `keyId` (base64url) of `userId` for, to open or make the wrap
 * with `salt`: `SHA-256(label | 0x00 | salt | account | credential ID)` (module docs). Never sent at
 * a routine sign-in.
 */
export async function signerPrfInput(salt: Uint8Array, userId: string, keyId: string): Promise<Uint8Array<ArrayBuffer>> {
  if (salt.length !== SIGNER_SALT_BYTES) throw new Error("roster signer salt is not 32 bytes");
  const label = new TextEncoder().encode(SIGNER_PRF_LABEL);
  const account = uuidBytes(userId);
  const credential = credentialBytes(keyId);
  const message = new Uint8Array(label.length + 1 + salt.length + account.length + credential.length);
  let at = 0;
  for (const part of [label, Uint8Array.of(0), salt, account, credential]) { message.set(part, at); at += part.length; }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", message));
}

/** Whether two byte strings are equal (public values only: salts and PRF inputs). */
function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, index) => byte === b[index]);
}

/**
 * Whether a signer wrap must be refused because its `salt` or its derived `input` equals one of the
 * credential's vault inputs (`vaultInputs`: the account-key wrap's stored `prf_input` and the input
 * the sign-in actually sent). A server that swapped them would get the signer's PRF output asked for
 * at a routine sign-in; this catches that whatever the salt's name (orch, #926 r3 paper review).
 */
export function collidesWithVaultInput(salt: Uint8Array, input: Uint8Array, vaultInputs: readonly Uint8Array[]): boolean {
  return vaultInputs.some((vault) => sameBytes(vault, salt) || sameBytes(vault, input));
}

/** The AES-GCM key one wrap uses, from the passkey's PRF output and the wrap's salt. */
async function wrapKey(prf: Uint8Array, salt: Uint8Array<ArrayBuffer>, info: Uint8Array<ArrayBuffer>, use: KeyUsage): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", prf.slice(), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, base, { name: "AES-GCM", length: 256 }, false, [use]);
}

/** A new random seed. The caller wraps it, uses it within its ceremony and wipes it. */
export function newSignerSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(SIGNER_SEED_BYTES));
}

/**
 * Wrap `seed` for `userId` and the passkey `keyId` (base64url) under that passkey's `prf` output for
 * {@link signerPrfInput}(`salt`, ...), with `salt` from {@link newSignerSalt}.
 */
export async function sealSignerSeed(prf: Uint8Array, seed: Uint8Array, userId: string, keyId: string, salt: Uint8Array): Promise<Uint8Array> {
  if (seed.length !== SIGNER_SEED_BYTES) throw new Error("roster signer seed is not 64 bytes");
  if (salt.length !== SIGNER_SALT_BYTES) throw new Error("roster signer salt is not 32 bytes");
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const info = context(userId, keyId);
  const key = await wrapKey(prf, salt.slice(), info, "encrypt");
  const plain = seed.slice();
  try {
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: info }, key, plain));
    const out = new Uint8Array(SEALED_SIGNER_BYTES);
    out.set(salt);
    out.set(nonce, SIGNER_SALT_BYTES);
    out.set(sealed, SIGNER_SALT_BYTES + NONCE_BYTES);
    return out;
  } finally {
    plain.fill(0);
  }
}

/** Open a wrap made by {@link sealSignerSeed}; rejects for another passkey, account, PRF output or altered bytes. */
export async function openSignerSeed(prf: Uint8Array, sealed: Uint8Array, userId: string, keyId: string): Promise<Uint8Array> {
  const salt = signerSaltOf(sealed);
  const info = context(userId, keyId);
  const key = await wrapKey(prf, salt, info, "decrypt");
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: sealed.slice(SIGNER_SALT_BYTES, SIGNER_SALT_BYTES + NONCE_BYTES), additionalData: info },
    key,
    sealed.slice(SIGNER_SALT_BYTES + NONCE_BYTES),
  );
  return new Uint8Array(plain);
}

/** The account whose ceremony passkey has no wrap while another of its passkeys holds the seed. */
let onOtherPasskey: string | undefined;

/** The admin account whose sign-in found no roster anchor anywhere (see {@link markRosterAnchorMissing}). */
let anchorMissing: string | undefined;

/**
 * Note that `userId` authenticated a ceremony with a passkey that has no seed wrap while another of
 * their passkeys holds the seed (#801 U5, owner question Q-U5PK2): that ceremony cannot sign.
 */
export function markSignerOnOtherPasskey(userId: string): void {
  onOtherPasskey = userId;
}

/**
 * Whether `userId`'s last ceremony found the seed wrapped only under their other passkey. The hook
 * for the "use your other passkey" message; the message itself waits for the owner's answer to
 * Q-U5PK2.
 */
export function signerOnOtherPasskey(userId: string): boolean {
  return onOtherPasskey === userId;
}

/**
 * Note that admin `userId` signed in on a browser that trusts no roster, with no sealed anchor on
 * the account and no pending genesis (#801 U5, D498; orch 2026-12-12 on review P2-3). A sign-in
 * signs nothing: it is either a new account on a server whose roster another device made, a person
 * who lost every admin device, or an owner whose setup never finished (the owner is offered "Finish
 * setup", `roster-setup.ts`). The D498 path asks which, and a reset waits 3 days.
 */
export function markRosterAnchorMissing(userId: string): void {
  anchorMissing = userId;
}

/**
 * Whether `userId`'s session found no roster anchor at sign-in. The hook for the D498 question
 * ("new account, or lost every admin device?"); the screen itself is not built yet.
 */
export function rosterAnchorMissing(userId: string): boolean {
  return anchorMissing === userId;
}

/** Drop the session's signer marks (sign-out). There is no seed to drop: none outlives its ceremony. */
export function forgetSignerMarks(): void {
  onOtherPasskey = undefined;
  anchorMissing = undefined;
}
