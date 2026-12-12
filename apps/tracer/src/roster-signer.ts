// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The person's roster signer seed: its per-passkey wraps and its session copy (#801 U5, D449;
 * owner Q5 (c), Q-U5KEY).
 *
 * Each person has one random 64-byte seed for their composite roster signing key. It is made in
 * this browser and leaves it only wrapped under one passkey's PRF output, so the server keeps
 * envelopes it can never open (`wraps` kind `roster_signer`, one per passkey, saved with
 * `roster-signer-save`):
 *
 * ```text
 * sealed = salt [32] | nonce [12] | AES-256-GCM(seed [64]) | tag [16]      (124 bytes)
 * key    = HKDF-SHA-256(PRF output, salt, info = context)
 * aad    = context = "infraternal/roster/signer-wrap/v1|" + user ID + "|" + credential ID
 * ```
 *
 * The context names the account and the passkey, so a wrap copied to another passkey or account
 * never opens. The label is registered in contracts/u5-roles.md §7.
 *
 * Sign-in opens the wrap of the passkey just used, with the PRF output that sign-in already has:
 * the person does not authenticate again and there is no extra round trip. The seed is then held
 * here, in this page's memory, for the signed-in session (Q-U5KEY), so a roster signature needs
 * no further authentication. Sign-out and a reload drop it; the next sign-in opens it again. The
 * signer WebAssembly (`packages/browser-signer`) is loaded and a signer made from the seed only
 * when something is signed (`roster-genesis.on-demand.ts`), so a sign-in never loads it.
 */

/** HKDF info and AES-GCM data label (`infraternal_roster::ceremony::SIGNER_WRAP_LABEL`). */
export const SIGNER_WRAP_LABEL = "infraternal/roster/signer-wrap/v1";

/** Seed size: 32 bytes for the ML-DSA-65 half, 32 for the Ed25519 half (D434). */
export const SIGNER_SEED_BYTES = 64;

/** HKDF salt size, fresh per wrap. */
const SALT_BYTES = 32;

/** AES-GCM nonce size. */
const NONCE_BYTES = 12;

/** Sealed size (`SEALED_SIGNER_BYTES` in crates/infraternal-server/src/auth/roster_genesis.rs). */
export const SEALED_SIGNER_BYTES = SALT_BYTES + NONCE_BYTES + SIGNER_SEED_BYTES + 16;

/** The `wraps` kind the server keeps signer wraps under. */
export const SIGNER_KIND = "roster_signer";

/** The HKDF info and AES-GCM additional data for `userId`'s passkey `keyId` (base64url). */
function context(userId: string, keyId: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(`${SIGNER_WRAP_LABEL}|${userId}|${keyId}`);
}

/** The AES-GCM key one wrap uses, from the passkey's PRF output and the wrap's salt. */
async function wrapKey(prf: Uint8Array, salt: Uint8Array<ArrayBuffer>, info: Uint8Array<ArrayBuffer>, use: KeyUsage): Promise<CryptoKey> {
  const base = await crypto.subtle.importKey("raw", prf.slice(), "HKDF", false, ["deriveKey"]);
  return crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, base, { name: "AES-GCM", length: 256 }, false, [use]);
}

/** A new random seed. The caller wraps it and keeps it with {@link holdSignerSeed}. */
export function newSignerSeed(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(SIGNER_SEED_BYTES));
}

/** Wrap `seed` under one passkey's `prf` output for `userId` and the passkey `keyId` (base64url). */
export async function sealSignerSeed(prf: Uint8Array, seed: Uint8Array, userId: string, keyId: string): Promise<Uint8Array> {
  if (seed.length !== SIGNER_SEED_BYTES) throw new Error("roster signer seed is not 64 bytes");
  const salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
  const nonce = crypto.getRandomValues(new Uint8Array(NONCE_BYTES));
  const info = context(userId, keyId);
  const key = await wrapKey(prf, salt, info, "encrypt");
  const plain = seed.slice();
  try {
    const sealed = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: info }, key, plain));
    const out = new Uint8Array(SEALED_SIGNER_BYTES);
    out.set(salt);
    out.set(nonce, SALT_BYTES);
    out.set(sealed, SALT_BYTES + NONCE_BYTES);
    return out;
  } finally {
    plain.fill(0);
  }
}

/** Open a wrap made by {@link sealSignerSeed}; rejects for another passkey, account or altered bytes. */
export async function openSignerSeed(prf: Uint8Array, sealed: Uint8Array, userId: string, keyId: string): Promise<Uint8Array> {
  if (sealed.length !== SEALED_SIGNER_BYTES) throw new Error("roster signer wrap has the wrong size");
  const info = context(userId, keyId);
  const key = await wrapKey(prf, sealed.slice(0, SALT_BYTES), info, "decrypt");
  const plain = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: sealed.slice(SALT_BYTES, SALT_BYTES + NONCE_BYTES), additionalData: info },
    key,
    sealed.slice(SALT_BYTES + NONCE_BYTES),
  );
  return new Uint8Array(plain);
}

/** The seed held for the signed-in session, with the account it belongs to. */
let held: { userId: string; seed: Uint8Array } | undefined;

/** The account whose sign-in passkey has no wrap while another of its passkeys holds the seed. */
let onOtherPasskey: string | undefined;

/** The admin account whose sign-in found no roster anchor anywhere (see {@link markRosterAnchorMissing}). */
let anchorMissing: string | undefined;

/** Hold a copy of `seed` for `userId`'s session, replacing (and wiping) any earlier one. */
export function holdSignerSeed(userId: string, seed: Uint8Array): void {
  forgetSignerSeed();
  held = { userId, seed: seed.slice() };
}

/**
 * Note that `userId` signed in with a passkey that has no seed wrap while another of their
 * passkeys holds the seed (#801 U5, owner question Q-U5PK2): this session cannot sign roster
 * changes. Replaces any held seed.
 */
export function markSignerOnOtherPasskey(userId: string): void {
  forgetSignerSeed();
  onOtherPasskey = userId;
}

/**
 * Whether `userId`'s session lacks the seed because it is wrapped only under their other
 * passkey. The hook for the "sign in with your other passkey" message; the message itself waits
 * for the owner's answer to Q-U5PK2.
 */
export function signerOnOtherPasskey(userId: string): boolean {
  return onOtherPasskey === userId;
}

/**
 * Note that admin `userId` signed in on a browser that trusts no roster, with no sealed anchor on
 * the account and no pending genesis (#801 U5, D498; orch 2026-12-12 on review P2-3). Only the
 * owner's new account page signs a genesis, so this session signs nothing: it is either a new
 * account on a server whose roster another device made, or a person who lost every admin device.
 * The D498 path asks which, and a reset waits 3 days. Call it after {@link holdSignerSeed}.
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

/** A copy of the held seed when it belongs to `userId`; the caller wipes the copy after use. */
export function heldSignerSeed(userId: string): Uint8Array | undefined {
  return held?.userId === userId ? held.seed.slice() : undefined;
}

/** Wipe and drop the held seed (sign-out). */
export function forgetSignerSeed(): void {
  held?.seed.fill(0);
  held = undefined;
  onOtherPasskey = undefined;
  anchorMissing = undefined;
}
