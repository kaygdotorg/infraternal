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

/** The 4-byte marker every anchor starts with (`ANCHOR_MARKER` in roster.rs). */
const ANCHOR_MARKER = [0x49, 0x52, 0x50, 0x31]; // "IRP1"

/** Base64url characters in a pin code: an anchor is a multiple of 3 bytes, so there is never padding. */
const ANCHOR_CODE_CHARS = (ANCHOR_BYTES / 3) * 4;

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

/** Throw `malformed` unless `anchor` has the anchor size and starts with the `IRP1` marker. */
function checkAnchor(anchor: Uint8Array): void {
  if (anchor.length !== ANCHOR_BYTES) throw new RosterRefusedError("malformed", "anchor has the wrong size");
  for (let i = 0; i < ANCHOR_MARKER.length; i += 1) {
    if (anchor[i] !== ANCHOR_MARKER[i]) throw new RosterRefusedError("malformed", "anchor has the wrong marker");
  }
}

/** The floor as the full unsigned 64-bit value, for comparisons that must not round. */
function floorBits(anchor: Uint8Array): bigint {
  checkAnchor(anchor);
  return new DataView(anchor.buffer, anchor.byteOffset, anchor.byteLength).getBigUint64(ANCHOR_GENESIS_BYTES);
}

/**
 * The highest generation an anchor has seen (its last 8 bytes, big endian).
 *
 * A floor past 2^53 cannot be a real generation and would round as a number, so it is `malformed`
 * rather than silently compared wrong. Comparisons between anchors use the exact 64-bit value.
 */
export function anchorFloor(anchor: Uint8Array): number {
  const floor = floorBits(anchor);
  if (floor > BigInt(Number.MAX_SAFE_INTEGER)) throw new RosterRefusedError("malformed", "anchor floor is out of range");
  return Number(floor);
}

/** Whether two anchors name the same deployment and genesis (they may differ in floor). Anchors without the marker never match. */
export function sameRoster(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== ANCHOR_BYTES || b.length !== ANCHOR_BYTES) return false;
  for (let i = 0; i < ANCHOR_MARKER.length; i += 1) if (a[i] !== ANCHOR_MARKER[i]) return false;
  for (let i = 0; i < ANCHOR_GENESIS_BYTES; i += 1) if (a[i] !== b[i]) return false;
  return true;
}

/**
 * Combine two anchors for the same roster by keeping the higher floor. Anchors for different
 * rosters do not combine: the result is `undefined`, and the caller keeps the one it trusts.
 * Floors compare as exact 64-bit values.
 */
export function higherAnchor(a: Uint8Array, b: Uint8Array): Uint8Array | undefined {
  if (!sameRoster(a, b)) return undefined;
  return floorBits(b) > floorBits(a) ? b : a;
}

/** Base64url without padding, for pin codes. */
function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/**
 * Standard or url-safe base64 to bytes.
 *
 * @throws {@link RosterRefusedError} `malformed` for text that is not base64, so a hostile server
 * answer surfaces as a roster refusal rather than a stray `DOMException`.
 */
export function fromBase64(text: string): Uint8Array {
  if (typeof text !== "string") throw new RosterRefusedError("malformed", "roster bytes are not text");
  const standard = text.replaceAll("-", "+").replaceAll("_", "/");
  let binary: string;
  try {
    binary = atob(standard + "=".repeat((4 - (standard.length % 4)) % 4));
  } catch {
    throw new RosterRefusedError("malformed", "roster bytes are not base64");
  }
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) out[i] = binary.charCodeAt(i);
  return out;
}

/** The pin code for `anchor`: `irp1:` and the anchor in base64url (149 characters). */
export function encodeAnchorCode(anchor: Uint8Array): string {
  checkAnchor(anchor);
  return ANCHOR_CODE_PREFIX + toBase64Url(anchor);
}

/**
 * Read a pin code back into anchor bytes; surrounding spaces are ignored.
 *
 * The body must be exactly the unpadded base64url of one anchor: no padding, no standard-base64
 * characters and no other length, so one anchor has exactly one pin code.
 */
export function decodeAnchorCode(code: string): Uint8Array {
  const trimmed = code.trim();
  if (!trimmed.startsWith(ANCHOR_CODE_PREFIX)) throw new RosterRefusedError("malformed", "not a roster pin code");
  const body = trimmed.slice(ANCHOR_CODE_PREFIX.length);
  if (body.length !== ANCHOR_CODE_CHARS || !/^[A-Za-z0-9_-]+$/.test(body)) {
    throw new RosterRefusedError("malformed", "pin code is not base64url");
  }
  const anchor = fromBase64(body);
  checkAnchor(anchor);
  return anchor;
}
