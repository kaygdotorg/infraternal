// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Reads a host's join link out of the address bar, once, before the first request (contract
 * `contracts/join-link.md` §3, D498, #801).
 *
 * A join link is exactly `<origin>/#join=<user_code>&k=<b64u(s)>`:
 * - `<origin>` is this page's own origin;
 * - the path is `/` and there is no query;
 * - the fragment is `join=`, 16 base64url characters, `&k=`, and 43 base64url characters that
 *   decode to 32 bytes and re-encode to the same text (the last character's two spare bits are 0);
 * - nothing else: no other part, order or case, no percent-encoding and no whitespace.
 *
 * The secret `s` never becomes a string here: it is decoded character by character into a
 * `Uint8Array`, which the caller hands to the WASM approver (`JoinRequest`), which zeroes it.
 * The caller zeroes it too with `fill(0)` if it drops the link instead.
 *
 * Any other link is refused: the page says the link is incomplete and shows no Approve control.
 */

/** Length of the server's user code (`USER_CODE_LENGTH` in crates/infraternal-sign-in). */
export const JOIN_USER_CODE_LENGTH = 16;
/** Length of `b64u(s)`: 32 bytes as unpadded base64url. */
export const JOIN_KEY_TEXT_LENGTH = 43;
/** Length of the secret in bytes. */
export const JOIN_SECRET_BYTES = 32;

/** What the page tells a person whose link was refused (contract §3). */
export const JOIN_LINK_INCOMPLETE = "This link is incomplete. Copy or scan it again from the device.";

/** A join link that has the exact shape, or the reason it was refused. */
export type JoinLink = { userCode: string; secret: Uint8Array } | { error: string };

/** The base64url alphabet, by character code: 0–63, or -1 for any other character. */
const ALPHABET = (() => {
  const values = new Int8Array(128).fill(-1);
  const letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
  for (let index = 0; index < letters.length; index++) values[letters.charCodeAt(index)] = index;
  return values;
})();

/** The 6-bit value of the character at `index`, or -1 when it is not base64url. */
function sextet(text: string, index: number): number {
  const code = text.charCodeAt(index);
  return code < 128 ? (ALPHABET[code] ?? -1) : -1;
}

/** True when every character of `text` is base64url. */
function isBase64Url(text: string): boolean {
  for (let index = 0; index < text.length; index++) if (sextet(text, index) < 0) return false;
  return true;
}

/**
 * Decode the 43-character key into 32 bytes, refusing a non-canonical last character. Returns
 * undefined for anything else. The bits pass through numbers only, never through a string.
 */
function decodeKey(text: string): Uint8Array | undefined {
  if (text.length !== JOIN_KEY_TEXT_LENGTH || !isBase64Url(text)) return undefined;
  // 43 characters carry 258 bits: 256 for the key and 2 spare bits that must be zero.
  if ((sextet(text, JOIN_KEY_TEXT_LENGTH - 1) & 0b11) !== 0) return undefined;
  const out = new Uint8Array(JOIN_SECRET_BYTES);
  let bits = 0;
  let held = 0;
  let at = 0;
  for (let index = 0; index < text.length; index++) {
    bits = ((bits << 6) | sextet(text, index)) & 0xffffff;
    held += 6;
    if (held >= 8) {
      held -= 8;
      if (at < JOIN_SECRET_BYTES) out[at++] = (bits >> held) & 0xff;
    }
  }
  return at === JOIN_SECRET_BYTES ? out : undefined;
}

/**
 * Parse `href` as a join link for this page's `origin` (for example `location.origin`), with
 * the exact shape of contract §3.
 */
export function parseJoinLink(href: string, origin: string): JoinLink {
  const prefix = `${origin}/#`;
  if (!href.startsWith(prefix)) return { error: JOIN_LINK_INCOMPLETE };
  const fragment = href.slice(prefix.length);
  const codeStart = "join=".length;
  const keyStart = codeStart + JOIN_USER_CODE_LENGTH + "&k=".length;
  if (
    fragment.length !== keyStart + JOIN_KEY_TEXT_LENGTH ||
    !fragment.startsWith("join=") ||
    fragment.slice(codeStart + JOIN_USER_CODE_LENGTH, keyStart) !== "&k="
  ) {
    return { error: JOIN_LINK_INCOMPLETE };
  }
  const userCode = fragment.slice(codeStart, codeStart + JOIN_USER_CODE_LENGTH);
  if (!isBase64Url(userCode)) return { error: JOIN_LINK_INCOMPLETE };
  const secret = decodeKey(fragment.slice(keyStart));
  if (secret === undefined) return { error: JOIN_LINK_INCOMPLETE };
  return { userCode, secret };
}

/** True when the address carries a join link fragment, well formed or not. */
export function hasJoinFragment(location: Pick<Location, "hash">): boolean {
  return /(^#|&)join=/i.test(location.hash) || /(^#|&)k=/i.test(location.hash);
}

/**
 * Read the join link in the address bar, if any, and replace the address with `<origin>/`
 * before anything else runs (contract §3 "On load"). Returns undefined when the address carries
 * no join fragment, and leaves it untouched then.
 *
 * The replacement does not erase the visit the browser already recorded; the secret dies with
 * its request, which is what makes that copy harmless.
 */
export function takeJoinLink(
  location: Pick<Location, "href" | "hash" | "origin">,
  history: Pick<History, "replaceState" | "state">,
): JoinLink | undefined {
  if (!hasJoinFragment(location)) return undefined;
  const link = parseJoinLink(location.href, location.origin);
  history.replaceState(history.state, "", `${location.origin}/`);
  return link;
}
