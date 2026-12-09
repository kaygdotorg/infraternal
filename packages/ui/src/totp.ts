// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The six-digit one-time code of a Secrets field (D455), made from its setup key the standard way (RFC 6238 over RFC 4226:
 * HMAC-SHA-1 of the 30-second step, dynamic truncation). The key is the Base32 text an authenticator setup shows
 * (RFC 4648; spaces, dashes and padding are ignored, any letter case is read).
 *
 * The browser's own Web Crypto does the HMAC, so no code library is added; it is asynchronous, so callers draw a code when the
 * promise settles. A key that is not Base32, or a page without Web Crypto (a non-secure origin), gives `undefined`, and the
 * caller shows that no code can be made rather than a wrong one. Nothing here keeps the key or the code after the call.
 */

/** How long one code lasts, in milliseconds (the standard's default step). */
export const TOTP_PERIOD_MS = 30_000;

/** Milliseconds left in the current period of a code. */
export const totpRemaining = (now: number): number => TOTP_PERIOD_MS - (now % TOTP_PERIOD_MS);

/**
 * A setup key in the form the standard writes it: upper case, with no spaces or dashes (the groups a setup page prints)
 * and no `=` padding at the end (an authenticator address leaves it out). Characters outside Base32 are kept, so a reader
 * still refuses them.
 */
export const setupKeyText = (text: string): string => text.toUpperCase().replace(/[\s-]/gu, "").replace(/=+$/u, "");

/** The Base32 alphabet of RFC 4648. */
const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/** The bytes of a Base32 setup key, or `undefined` when it holds a character outside the alphabet or no bytes at all. */
export function base32Bytes(text: string): Uint8Array<ArrayBuffer> | undefined {
  const clean = text.toUpperCase().replace(/[\s=-]/gu, "");
  const bytes: number[] = [];
  let buffer = 0, bits = 0;
  for (const char of clean) {
    const value = ALPHABET.indexOf(char);
    if (value < 0) return undefined;
    buffer = (buffer << 5) | value;
    bits += 5;
    if (bits >= 8) { bits -= 8; bytes.push((buffer >>> bits) & 0xff); }
    // Only the low `bits` bits are still unread; dropping the rest keeps the number small.
    buffer &= (1 << bits) - 1;
  }
  return bytes.length ? new Uint8Array(bytes) : undefined;
}

/**
 * The code for a raw key at a time, with `digits` digits (6 by default). Exposed with raw bytes so the test can use the
 * standard's own test vectors; the product calls {@link totpCode}.
 */
export async function totpFromKey(key: Uint8Array<ArrayBuffer>, now: number, digits = 6): Promise<string | undefined> {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) return undefined;
  const step = Math.floor(now / TOTP_PERIOD_MS);
  const counter = new Uint8Array(8);
  // The step as a 64-bit big-endian number; JavaScript's bit operators are 32-bit, so the high word is divided out.
  new DataView(counter.buffer).setUint32(0, Math.floor(step / 2 ** 32));
  new DataView(counter.buffer).setUint32(4, step >>> 0);
  const hmacKey = await subtle.importKey("raw", key, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const mac = new Uint8Array(await subtle.sign("HMAC", hmacKey, counter));
  const offset = mac[mac.length - 1]! & 0x0f;
  const binary = ((mac[offset]! & 0x7f) << 24) | (mac[offset + 1]! << 16) | (mac[offset + 2]! << 8) | mac[offset + 3]!;
  return String(binary % 10 ** digits).padStart(digits, "0");
}

/** The six-digit code of a Base32 setup key at `now`; `undefined` when the key is not Base32 or Web Crypto is missing. */
export async function totpCode(setupKey: string, now: number): Promise<string | undefined> {
  const key = base32Bytes(setupKey);
  return key ? totpFromKey(key, now) : undefined;
}
