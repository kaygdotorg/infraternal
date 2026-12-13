// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The tab's side of the first roster anchor (contract `contracts/first-anchor.md` §2 and §4,
 * #897 FA2).
 *
 * The Rust codec in the browser-peer WASM does every check: `checkFirstAnchorAnswer` checks the
 * relayed answer's tag against the tab's own secret and origin, then the record's §2 checks. It
 * returns nothing, because the record is the answer's first 240 bytes and the page already holds
 * them. This file reads the fields from the page's own checked copy, at the fixed offsets §2
 * gives. A getter class in the WASM cost a shim and a drop path per field (#897, D511 size caps).
 *
 * {@link verifyFirstAnchorAnswer} is the only way to get fields from an answer: it copies the
 * answer into a buffer it allocates ({@link ownCopy}), has the codec check that copy, and reads
 * the fields from the same buffer reference with constructor-made views. It never asks a typed
 * array for its `buffer` or `byteLength` after the check (both are realm getters a script could
 * redefine), so nothing is read from bytes the codec did not accept. {@link readAnchorRecord}
 * reads a record that already passed the codec (for example the one inside a checked pairing
 * payload); it checks only the length.
 *
 * {@link formatFirstAnchorLink} writes the link the tab shows (§3). The codec checks only the
 * origin and the code; the text is written here, so the WASM carries no base64 engine for it.
 *
 * Every entry point refuses, with an `input: <what>` error, bytes that are not a plain
 * `Uint8Array` ({@link isPlainBytes}: no raw or shared `ArrayBuffer`, no `DataView`, no Proxy)
 * and strings that are not primitive strings. The codec, the copy and the link then all use the
 * one value checked.
 *
 * This file has no WASM import. The tab passes the browser-peer module's exports as the codec.
 */

import { isPlainBytes, ownCopy, wipe } from "./own-bytes";

/** Bytes of an anchor record (§2). */
export const ANCHOR_RECORD_BYTES = 240;
/** Bytes of a tag (§4). */
const TAG_BYTES = 32;
/** Where the deployment ID starts: after "IAR1" and the pin's "IFR2". */
const DEPLOYMENT_AT = 8;
/** Bytes of a deployment ID. */
const DEPLOYMENT_BYTES = 32;
/** Where the pin's big-endian u64 generation starts. */
const GENERATION_AT = DEPLOYMENT_AT + DEPLOYMENT_BYTES;
/** Where the 64-byte head starts. */
const HEAD_AT = GENERATION_AT + 8;
/** Bytes of a head or genesis digest. */
const DIGEST_BYTES = 64;
/** Where the 64-byte genesis digest starts: after the 172-byte pin (whose state digest is zero). */
const GENESIS_AT = 4 + 172;

/** The fields of a checked anchor record (§2). Every array is a fresh copy. */
export interface AnchorRecordFields {
  /** The 32-byte deployment ID. */
  deployment: Uint8Array;
  /** The pin's generation, exact. */
  generation: bigint;
  /** The 64-byte head digest at that generation. */
  head: Uint8Array;
  /** The 64-byte genesis digest the approver verified. */
  genesisDigest: Uint8Array;
  /** The 240 record bytes, for the extension's hand-off to a tab. */
  bytes: Uint8Array;
}

/** The codec export this file calls; it throws the contract reason or `input: <what>` as a string. */
export interface FirstAnchorCodec {
  /** §4: the tag (with the tab's own secret and origin), then the record's §2 checks. */
  checkFirstAnchorAnswer(secret: Uint8Array, origin: string, answer: Uint8Array): void;
}

/**
 * The fields of the anchor record at `offset` in `buffer`, every one a fresh copy. Only for a
 * buffer this module or {@link ownCopy} allocated, whose bytes the codec accepted and whose length
 * the caller measured: views are built with constructors from that buffer reference.
 */
export function anchorFieldsAt(buffer: ArrayBuffer, offset: number): AnchorRecordFields {
  const part = (at: number, length: number) => new Uint8Array(new Uint8Array(buffer, offset + at, length));
  return {
    deployment: part(DEPLOYMENT_AT, DEPLOYMENT_BYTES),
    generation: new DataView(buffer, offset, ANCHOR_RECORD_BYTES).getBigUint64(GENERATION_AT),
    head: part(HEAD_AT, DIGEST_BYTES),
    genesisDigest: part(GENESIS_AT, DIGEST_BYTES),
    bytes: part(0, ANCHOR_RECORD_BYTES),
  };
}

/**
 * Read the fields of a 240-byte anchor record that already passed the codec's §2 checks.
 *
 * @throws {Error} when `record` is not a plain 240-byte `Uint8Array`; that is a caller bug, not a
 * sender's refusal.
 */
export function readAnchorRecord(record: Uint8Array): AnchorRecordFields {
  if (!isPlainBytes(record)) throw new Error("input: anchor record is not a plain Uint8Array");
  const own = ownCopy(record);
  if (own.length !== ANCHOR_RECORD_BYTES) throw new Error("input: anchor record is not 240 bytes");
  return anchorFieldsAt(own.buffer, 0);
}

/**
 * Check the relayed `answer` (record ‖ tag, 272 bytes) with the tab's own `secret` and `origin`,
 * and return the checked record's fields.
 *
 * The answer and the secret are copied into buffers this function allocates, the codec checks
 * those copies, and the fields come from the answer copy's buffer reference. The secret's copy is
 * zeroed afterwards. A refusal throws the codec's text unchanged (the
 * contract reason, or `input: ...`).
 *
 * @throws {Error} `input: ...` when `answer` or `secret` is not a plain `Uint8Array`, or its
 * buffer is detached, or `origin` is not a primitive string.
 */
export function verifyFirstAnchorAnswer(
  codec: FirstAnchorCodec,
  secret: Uint8Array,
  origin: string,
  answer: Uint8Array,
): AnchorRecordFields {
  if (!isPlainBytes(secret)) throw new Error("input: secret is not a plain Uint8Array");
  if (typeof origin !== "string") throw new Error("input: origin is not a string");
  if (!isPlainBytes(answer)) throw new Error("input: answer is not a plain Uint8Array");
  // Both inputs are private copies before the codec sees anything: no caller view reaches it, so
  // another writer to the caller's memory cannot change what is checked.
  const ownSecret = ownCopy(secret);
  try {
    const own = ownCopy(answer);
    codec.checkFirstAnchorAnswer(ownSecret.bytes, origin, own.bytes);
    // The codec refuses any answer that is not exactly record ‖ 32-byte tag, so this holds here.
    if (own.length !== ANCHOR_RECORD_BYTES + TAG_BYTES) throw new Error("input: answer is not 272 bytes");
    return anchorFieldsAt(own.buffer, 0);
  } finally {
    wipe(ownSecret.bytes);
  }
}

/** Bytes of the tab's one-time secret `s` (§3). */
const SECRET_BYTES = 32;

/** The codec export {@link formatFirstAnchorLink} calls; it throws `link_shape` as a string. */
export interface FirstAnchorLinkCodec {
  /** §3: the origin is canonical by shape and the code is 16 base64url characters. */
  checkFirstAnchorLinkParts(origin: string, code: string): void;
}

/** Unpadded base64url (RFC 4648 §5) of the `length` bytes of `buffer`, as §3 writes the secret. */
function base64Url(buffer: ArrayBuffer, length: number): string {
  const bytes = new Uint8Array(buffer, 0, length);
  let binary = "";
  for (let i = 0; i < length; i += 1) binary += String.fromCharCode(bytes[i] ?? 0);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
}

/**
 * The link the tab shows (§3): `<origin>/#anchor=<code>&k=<base64url(secret)>`.
 *
 * The codec checks `origin` and `code` first, with the same rules the native formatter uses, so
 * a refused part throws the codec's `link_shape` and nothing is written. The codec and the text
 * use the same primitive strings, and the secret is written from a private copy.
 *
 * @throws {Error} `input: ...` when `secret` is not a plain 32-byte `Uint8Array` or `origin` or
 * `code` is not a primitive string; that is a caller bug.
 */
export function formatFirstAnchorLink(
  codec: FirstAnchorLinkCodec,
  origin: string,
  code: string,
  secret: Uint8Array,
): string {
  if (typeof origin !== "string") throw new Error("input: origin is not a string");
  if (typeof code !== "string") throw new Error("input: code is not a string");
  if (!isPlainBytes(secret)) throw new Error("input: secret is not a plain Uint8Array");
  // A private copy, so the bytes written are the bytes whose length was checked.
  const own = ownCopy(secret);
  if (own.length !== SECRET_BYTES) throw new Error("input: secret is not 32 bytes");
  codec.checkFirstAnchorLinkParts(origin, code);
  return `${origin}/#anchor=${code}&k=${base64Url(own.buffer, own.length)}`;
}
