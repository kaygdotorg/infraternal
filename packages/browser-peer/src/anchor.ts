// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Roster anchors and pin codes (D449, #580): the small, WASM-free part of the tab's roster pin.
 *
 * An anchor is the trust a browser starts from: deployment ID, genesis digest and the highest
 * roster generation the account has seen (108 bytes, `Anchor` in
 * crates/infraternal-browser-peer/src/roster.rs). Sign-in code imports this file to merge
 * anchors without pulling in the WASM loader.
 */

/** Encoded size of an anchor: marker, deployment, genesis digest and floor (`Anchor::BYTES`). */
export const ANCHOR_BYTES = 108;

/** Bytes of an anchor that name the roster (marker, deployment, genesis digest), before the floor. */
const ANCHOR_GENESIS_BYTES = 100;

/** Prefix of a pin code, the text form of an anchor a trusted device shows (as text or a QR code). */
export const ANCHOR_CODE_PREFIX = "irp1:";

/** Why a roster was refused; the kinds the WASM verifier reports. */
export type RosterRefusalKind = "missing" | "tampered" | "rollback" | "malformed";

/**
 * A refused roster. `missing` means there was nothing to verify. The other kinds mean the server
 * sent bytes the administrators did not sign, an older roster, or a broken format.
 */
export class RosterRefusedError extends Error {
  /** The refusal kind. */
  readonly kind: RosterRefusalKind;

  /** Wrap a refusal of `kind` with the verifier's `detail`. */
  constructor(kind: RosterRefusalKind, detail: string) {
    super(`Roster refused (${kind}): ${detail}`);
    this.name = "RosterRefusedError";
    this.kind = kind;
  }
}

/** Turn a WASM `kind: detail` error string into a {@link RosterRefusedError}. */
export function rosterRefusal(error: unknown): RosterRefusedError {
  const text = typeof error === "string" ? error : error instanceof Error ? error.message : String(error);
  const match = /^(missing|tampered|rollback|malformed): (.*)$/s.exec(text);
  return match ? new RosterRefusedError(match[1] as RosterRefusalKind, match[2]!) : new RosterRefusedError("malformed", text);
}

/** The highest generation an anchor has seen (its last 8 bytes, big endian). */
export function anchorFloor(anchor: Uint8Array): number {
  if (anchor.length !== ANCHOR_BYTES) throw new RosterRefusedError("malformed", "anchor has the wrong size");
  return Number(new DataView(anchor.buffer, anchor.byteOffset, anchor.byteLength).getBigUint64(ANCHOR_GENESIS_BYTES));
}

/** Whether two anchors name the same deployment and genesis (they may differ in floor). */
export function sameRoster(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== ANCHOR_BYTES || b.length !== ANCHOR_BYTES) return false;
  for (let i = 0; i < ANCHOR_GENESIS_BYTES; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Combine two anchors for the same roster by keeping the higher floor. Anchors for different
 * rosters do not combine: the result is `undefined`, and the caller keeps the one it trusts.
 */
export function higherAnchor(a: Uint8Array, b: Uint8Array): Uint8Array | undefined {
  if (!sameRoster(a, b)) return undefined;
  return anchorFloor(b) > anchorFloor(a) ? b : a;
}

/** Base64url without padding, for pin codes. */
function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/** Standard or url-safe base64 to bytes. */
export function fromBase64(text: string): Uint8Array {
  const standard = text.replaceAll("-", "+").replaceAll("_", "/");
  const binary = atob(standard + "=".repeat((4 - (standard.length % 4)) % 4));
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** The pin code for `anchor`: `irp1:` and the anchor in base64url (150 characters). */
export function encodeAnchorCode(anchor: Uint8Array): string {
  anchorFloor(anchor);
  return ANCHOR_CODE_PREFIX + toBase64Url(anchor);
}

/** Read a pin code back into anchor bytes; surrounding spaces are ignored. */
export function decodeAnchorCode(code: string): Uint8Array {
  const trimmed = code.trim();
  if (!trimmed.startsWith(ANCHOR_CODE_PREFIX)) throw new RosterRefusedError("malformed", "not a roster pin code");
  let anchor: Uint8Array;
  try {
    anchor = fromBase64(trimmed.slice(ANCHOR_CODE_PREFIX.length));
  } catch {
    throw new RosterRefusedError("malformed", "pin code is not base64url");
  }
  anchorFloor(anchor);
  return anchor;
}
