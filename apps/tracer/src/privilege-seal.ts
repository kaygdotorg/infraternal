// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Seals a sudo, doas or root password in the browser for one root-upgrade try (D274, D376, #824).
 *
 * The host's rootless infraternal agent makes a one-use X25519 key for each try and the server hands its public half to the
 * page (`sealKey` from `POST /remote/hosts/privilege/begin`). This module seals the password to that key, so the server only
 * ever forwards bytes it can't read. It is the browser half of `crates/plugins/remote/src/privilege_seal.rs`, format version 1:
 *
 * ```text
 * sealed = 0x01 ‖ e_pub (32) ‖ nonce (12) ‖ AES-256-GCM(ciphertext ‖ tag 16)
 * dh     = X25519(e, seal_key)                 // e is a fresh key for every seal
 * key    = HKDF-SHA256(ikm = dh, salt = e_pub ‖ seal_pub,
 *                      info = "infraternal privilege seal v1" ‖ host (16) ‖ attempt (16) ‖ method)
 * aad    = "ifpriv1" ‖ host (16) ‖ attempt (16) ‖ method
 * ```
 *
 * The host id, the attempt id and the method are bound into both the key and the additional data, so a seal can't be
 * replayed to another host, try or way in. The unit test pins this file to the agent's fixed-key vector byte for byte.
 *
 * The password is turned into bytes only inside {@link sealPassword} and those bytes are overwritten before it returns.
 * (A JavaScript string can't be wiped; the caller drops its reference at once.)
 */

/** The only format version the infraternal agent opens. */
const VERSION = 1;
/** The longest password the agent accepts (`MAX_SECRET` there). */
export const MAX_SECRET_BYTES = 1024;
/** The HKDF info prefix; the version is part of it on purpose. */
const INFO = "infraternal privilege seal v1";
/** The additional-data prefix. */
const AAD = "ifpriv1";

/** The way in a password is sealed for; the agent derives a different key for each. */
export type SealMethod = "sudo" | "doas" | "su";

/**
 * Why a seal was refused before any crypto ran, so the caller can say what to fix: the password is empty or longer than the
 * agent takes, or the server's seal key or ids don't have the agent's shape. Anything else thrown by {@link sealPassword} comes
 * from the browser's WebCrypto (most often: no X25519).
 */
export class SealError extends Error {
  /** A refusal of this `kind`; `message` is for logs and tests, not for the person (the caller words it). */
  constructor(readonly kind: "empty" | "too-long" | "bad-key" | "bad-binding", message: string) { super(message); this.name = "SealError"; }
}

/** What one seal is bound to. Both ids are the server's canonical UUIDs (with or without dashes). */
export interface SealBinding { host: string; attempt: string; method: SealMethod }

/** Test-only inputs: a fixed ephemeral key (PKCS#8-free raw private and public bytes) and nonce, for the known-answer vector. */
export interface SealFixture { privateKey: Uint8Array; publicKey: Uint8Array; nonce: Uint8Array }

/** The 16 bytes of a UUID written in hex, with or without dashes. Throws on anything else. */
export function uuidBytes(id: string): Uint8Array {
  const hex = id.replaceAll("-", "");
  if (!/^[0-9a-fA-F]{32}$/.test(hex)) throw new Error("not a UUID");
  return Uint8Array.from({ length: 16 }, (_, i) => parseInt(hex.slice(i * 2, i * 2 + 2), 16));
}

/** Joins byte arrays. */
function concat(...parts: Uint8Array[]): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const part of parts) { out.set(part, at); at += part.length; }
  return out;
}

/** Unpadded-or-padded standard base64 to bytes (the server's `sealKey`). */
export function fromBase64(text: string): Uint8Array {
  return Uint8Array.from(atob(text), (c) => c.charCodeAt(0));
}

/** Bytes to standard base64 (the `sealed` field the server forwards). */
export function toBase64(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text);
}

/** Base64url without padding, for a JWK member. */
const b64url = (bytes: Uint8Array): string => toBase64(bytes).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");

/**
 * Seals `secret` to the host's one-use `sealKey` (32 raw bytes, base64 as the server sends it) for exactly `binding`, and
 * returns the base64 the server's `finish` takes. Throws a {@link SealError} when the password is empty or longer than the
 * agent accepts or the key or ids are malformed, and WebCrypto's own error when the browser lacks X25519. The password's
 * bytes and the shared secret are overwritten before it returns or throws. `fixture` exists only for the known-answer test.
 */
export async function sealPassword(sealKey: string, binding: SealBinding, secret: string, fixture?: SealFixture): Promise<string> {
  let sealPublic: Uint8Array;
  try { sealPublic = fromBase64(sealKey); } catch { throw new SealError("bad-key", "The host's seal key is malformed."); }
  if (sealPublic.length !== 32) throw new SealError("bad-key", "The host's seal key is malformed.");
  let host: Uint8Array;
  let attempt: Uint8Array;
  try { host = uuidBytes(binding.host); attempt = uuidBytes(binding.attempt); } catch { throw new SealError("bad-binding", "The host or attempt id is malformed."); }
  const method = new TextEncoder().encode(binding.method);
  const plain = new TextEncoder().encode(secret);
  // The shared X25519 secret, once derived: wiped in `finally` whatever happens after it exists.
  let shared: Uint8Array<ArrayBuffer> | undefined;
  try {
    if (!plain.length) throw new SealError("empty", "The password is empty.");
    if (plain.length > MAX_SECRET_BYTES) throw new SealError("too-long", `The password is longer than ${MAX_SECRET_BYTES} bytes.`);
    const subtle = crypto.subtle;
    let ephemeral: CryptoKey;
    let ephemeralPublic: Uint8Array;
    if (fixture) {
      ephemeral = await subtle.importKey("jwk", { kty: "OKP", crv: "X25519", d: b64url(fixture.privateKey), x: b64url(fixture.publicKey) }, { name: "X25519" }, false, ["deriveBits"]);
      ephemeralPublic = fixture.publicKey;
    } else {
      const pair = await subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]) as CryptoKeyPair;
      ephemeral = pair.privateKey;
      ephemeralPublic = new Uint8Array(await subtle.exportKey("raw", pair.publicKey));
    }
    const peer = await subtle.importKey("raw", concat(sealPublic), { name: "X25519" }, false, []);
    shared = new Uint8Array(await subtle.deriveBits({ name: "X25519", public: peer }, ephemeral, 256));
    const ikm = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const key = await subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: concat(ephemeralPublic, sealPublic), info: concat(new TextEncoder().encode(INFO), host, attempt, method) },
      ikm, { name: "AES-GCM", length: 256 }, false, ["encrypt"],
    );
    const nonce = fixture ? concat(fixture.nonce) : crypto.getRandomValues(new Uint8Array(12));
    const additionalData = concat(new TextEncoder().encode(AAD), host, attempt, method);
    const sealed = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData }, key, plain));
    return toBase64(concat(Uint8Array.of(VERSION), ephemeralPublic, nonce, sealed));
  } finally {
    plain.fill(0);
    shared?.fill(0);
  }
}
