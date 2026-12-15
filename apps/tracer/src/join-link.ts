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

/**
 * What the page says when it could not take a join link out of the address bar (contract §3 "On load"). A link left
 * there would stay in history and on screen, so the page goes no further: the secret is already zeroed, and the person
 * closes the page and opens the link again.
 */
export const JOIN_LINK_NOT_CLEARED = "Couldn't clear this link from the address bar. Close this page and open the link again.";

/**
 * How long a page keeps a join link's secret, counted from the moment it read the link (#901 G4 r3): the server ends
 * the request about this long after the device made it, so a later approval could only fail.
 */
export const JOIN_LINK_LIFETIME_MS = 10 * 60 * 1000;

/**
 * What a page says when it was put away (closed, or kept in the browser's back-forward cache) while a join link waited
 * for sign-in. The secret is gone by then, so the person brings the link again.
 */
export const JOIN_LINK_REOPEN = "This page was closed while the link was open. Open the link again from the device.";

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
  // The scheme is checked on its own (contract §3): a page served over plain http takes no link, even its own.
  if (!href.startsWith("https://") || !origin.startsWith("https://")) return { error: JOIN_LINK_INCOMPLETE };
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

/** A part whose value has a join key's shape: 43 base64url characters after the first `=`, the whole value. */
const KEY_SHAPED_VALUE = /^[^=]*=[A-Za-z0-9_-]{43}$/;
/** The names a fragment can use for an approval: a join link's `join` and `k`, and the waiting list's `waiting`. */
const APPROVAL_NAMES = new Set(["join", "k", "waiting"]);
/** The older fragments, read by `approval-link.ts`: only `join=` and `waiting=` codes in plain base64url, nothing else. */
const LEGACY_FRAGMENT = /^#(?:join|waiting)=[A-Za-z0-9_-]+(?:&(?:join|waiting)=[A-Za-z0-9_-]+)*$/;

/** How many times {@link joinFragmentKind} percent-decodes a fragment before it gives up and calls it an approval. */
const DECODE_ROUNDS = 3;
/**
 * The longest fragment {@link joinFragmentKind} decodes, in UTF-16 units. A join link is 68; every other fragment the
 * page uses is under 64. Anything longer is strict without being decoded, so a crafted address can't make the
 * classifier slow (#801).
 */
export const MAX_FRAGMENT_LENGTH = 4096;

/**
 * One round of percent-decoding, or undefined when any run of `%XX` escapes isn't valid UTF-8. The classifier treats
 * that as an approval, so a stray byte can't hide the escapes beside it by turning their run into something else
 * (#801). Text that isn't an escape (`%zz`) is left as it is. It never throws.
 */
function decodeOnce(text: string): string | undefined {
  let invalid = false;
  const decoded = text.replace(/(?:%[0-9a-f]{2})+/gi, (run) => {
    try {
      return UTF8.decode(Uint8Array.from(run.slice(1).split("%"), (hex) => parseInt(hex, 16)));
    } catch {
      invalid = true;
      return "";
    }
  });
  return invalid ? undefined : decoded;
}
/** Decodes escape bytes, throwing on anything that isn't valid UTF-8. */
const UTF8 = new TextDecoder("utf-8", { fatal: true });

/**
 * Compatibility decomposition (NFKD) with every combining mark (`\p{M}`) dropped. Full-width forms become ASCII and a
 * letter carrying any accent becomes the bare letter, so `ｊｏｉｎ`, `jóin` and `ḱ` all read as approval names.
 * Composing forms (NFKC) would turn `n` + U+0301 into `ń`, which the ASCII name filter then drops: a name that hid the
 * key (#801).
 */
function fold(text: string): string {
  return text.normalize("NFKD").replace(/\p{M}/gu, "");
}

/**
 * `fragment` made plain, or undefined when it can't be made plain, which the classifier treats as an approval:
 * - longer than {@link MAX_FRAGMENT_LENGTH}: not decoded at all;
 * - an escape that isn't valid UTF-8, in any round;
 * - still changing after {@link DECODE_ROUNDS} rounds.
 * The text is folded ({@link fold}) before the first round and after every round, so the escapes folding makes (a
 * full-width `％6b` becomes `%6b`, `％6b` with a combining dot too) are recognised by the next round. `+` is read as a
 * space, as a form decoder does.
 */
function plainFragment(fragment: string): string | undefined {
  if (fragment.length > MAX_FRAGMENT_LENGTH) return undefined;
  let text = fold(fragment.replaceAll("+", " "));
  for (let round = 0; round < DECODE_ROUNDS; round++) {
    const decoded = decodeOnce(text);
    const next = decoded === undefined ? undefined : fold(decoded);
    if (next === undefined) return undefined;
    if (next === text) return text;
    text = next;
  }
  return decodeOnce(text) === text ? text : undefined;
}

/**
 * Which reader a page's fragment goes to (#901 G4 r4).
 * - `none`: the fragment names no approval, so the page leaves it alone.
 * - `legacy`: exactly the older phone or waiting-list form, which `approval-link.ts` reads.
 * - `strict`: anything else that names an approval. Encoded or upper-case names, extra parts and every host link
 *   go here. {@link takeJoinLink} reads such a fragment exactly, or refuses it, and the address is cleared either way.
 *
 * Names are compared after the fragment is made plain (#801):
 * - it is percent-decoded up to {@link DECODE_ROUNDS} times (`+` read as a space, as a form decoder does), so
 *   `%256b` counts as `k` too, and folded before and after every round ({@link fold}: NFKD, combining marks dropped),
 *   so full-width `ＪＯＩＮ`, `ｋ`, `％6b` and accented `jóin` or `ḱ` read as `join` and `k` ({@link plainFragment});
 * - a fragment that can't be made plain (too long, an escape that isn't UTF-8, still changing after the last round)
 *   counts as an approval;
 * - a fragment of more than one part with a value shaped like a join key (43 base64url characters) counts as an
 *   approval whatever its names are, so a spelling this list doesn't foresee still can't keep a key in the bar;
 * - it is split at both `&` and `;`, the two separators query decoders accept;
 * - each name is lower-cased and kept to letters and digits, so `&K=`, `#?join=` (a leading `?` that a form decoder
 *   strips) and `+k` all count.
 *
 * None of these forms can slip past as "no approval here" with a code or a key left in the address bar. The rule is
 * deliberately wider than any reader: a fragment that merely looks like an approval is read strictly and refused,
 * which costs nothing. Only the exact link is ever accepted ({@link parseJoinLink}).
 *
 * This is the only classifier. The older reader runs only on a `legacy` result, and every `strict` fragment goes
 * through {@link takeStrictJoinFragment}, on load and in setup alike.
 */
export function joinFragmentKind(hash: string): "none" | "legacy" | "strict" {
  const fragment = hash.startsWith("#") ? hash.slice(1) : hash;
  if (fragment === "") return "none";
  const plain = plainFragment(fragment);
  if (plain === undefined) return "strict";
  const names = plain.split(/[&;]/).map((part) => (part.split("=", 1)[0] ?? "").toLowerCase().replace(/[^a-z0-9]/g, ""));
  if (names.some((name) => APPROVAL_NAMES.has(name))) return LEGACY_FRAGMENT.test(`#${fragment}`) ? "legacy" : "strict";
  // Fail closed (#801): a fragment of more than one part that carries a value shaped like a join key is
  // strict whatever its names say, so a name spelt in some way this function doesn't fold can't keep a key in the
  // address bar. The page's own one-part fragments (`#move-handoff=`, `#native-sign-in=`, action links) carry 43-char
  // codes too, and stay as they are.
  const parts = plain.split(/[&;]/);
  if (parts.length > 1 && parts.some((part) => KEY_SHAPED_VALUE.test(part))) return "strict";
  return "none";
}

/** True when the address carries a join link fragment, well formed or not. */
export function hasJoinFragment(location: Pick<Location, "hash">): boolean {
  return /(^#|&)join=/i.test(location.hash) || /(^#|&)k=/i.test(location.hash);
}

/**
 * Read the join link in the address bar, if any, and replace the address with `<origin>/`
 * before anything else runs (contract §3 "On load"). Returns undefined when the address carries
 * no join fragment, and leaves it untouched then. When the address can't be replaced, the parsed secret is zeroed and
 * the result is the error {@link JOIN_LINK_NOT_CLEARED}, which callers show as a dead end.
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
  try {
    history.replaceState(history.state, "", `${location.origin}/`);
  } catch {
    // The secret must not outlive a link that is still in the address bar: zero it before saying so (#901 G4 review).
    if (!("error" in link)) link.secret.fill(0);
    return { error: JOIN_LINK_NOT_CLEARED };
  }
  return link;
}

/**
 * Put `<origin>/` in the address bar in place of whatever approval fragment is there. Returns false when the browser
 * refuses, which callers treat as the dead end {@link JOIN_LINK_NOT_CLEARED}.
 */
export function clearJoinFragment(location: Pick<Location, "origin">, history: Pick<History, "replaceState" | "state">): boolean {
  try {
    history.replaceState(history.state, "", `${location.origin}/`);
    return true;
  } catch {
    return false;
  }
}

/**
 * The one way a `strict` fragment ({@link joinFragmentKind}) leaves the address bar, on load (`main.ts`) and in setup's
 * last step alike (#801). Returns undefined, touching nothing, when the fragment isn't `strict`. Otherwise
 * the address is always cleared before this returns, and the result is the exact host link or an error:
 * {@link JOIN_LINK_INCOMPLETE} for anything that isn't exactly `#join=<code>&k=<key>` (encoded or `?`-prefixed names
 * included, which {@link takeJoinLink} doesn't see), or {@link JOIN_LINK_NOT_CLEARED}, with any secret already zeroed,
 * when the browser won't change the address. It never throws.
 */
export function takeStrictJoinFragment(
  location: Pick<Location, "href" | "hash" | "origin">,
  history: Pick<History, "replaceState" | "state">,
): JoinLink | undefined {
  if (joinFragmentKind(location.hash) !== "strict") return undefined;
  let link: JoinLink | undefined;
  try {
    link = takeJoinLink(location, history);
  } catch {
    // takeJoinLink catches the address change itself; anything else here still must not leave a key behind.
    return clearJoinFragment(location, history) ? { error: JOIN_LINK_INCOMPLETE } : { error: JOIN_LINK_NOT_CLEARED };
  }
  if (link) return link;
  return clearJoinFragment(location, history) ? { error: JOIN_LINK_INCOMPLETE } : { error: JOIN_LINK_NOT_CLEARED };
}

/**
 * Take any approval fragment out of the address bar without reading it for use: a strict one through
 * {@link takeStrictJoinFragment} (its secret, if any, zeroed at once), an older one by clearing it. For a page that no
 * longer has anyone to hand a link to: a session that ended, or a link that arrives where nothing owns it. If the
 * browser won't change the address there is nothing more a page can do, and nothing was read.
 */
export function discardJoinFragment(
  location: Pick<Location, "href" | "hash" | "origin">,
  history: Pick<History, "replaceState" | "state">,
): void {
  const kind = joinFragmentKind(location.hash);
  if (kind === "none") return;
  if (kind === "legacy") {
    clearJoinFragment(location, history);
    return;
  }
  const link = takeStrictJoinFragment(location, history);
  if (link && "secret" in link) link.secret.fill(0);
}
