// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's open of a sealed pairing payload (contract `contracts/first-anchor.md` §6,
 * #897 FA2).
 *
 * The cipher runs in the browser's own Web Crypto (HKDF-SHA256 and AES-256-GCM), so the WASM file
 * the tab also loads carries no software AES. Every other §6 check runs in the Rust codec, reached
 * through {@link PairCodec}. {@link openPairSeal} is the only place the two halves meet, and it
 * fixes their order:
 *
 * 1. {@link pairAad} from the extension's own user and request IDs (never from the sealed bytes):
 *    the codec's `checkPairIds` checks both, `aad_id`, and this file writes the bytes.
 * 2. A length preflight on the caller's buffer against the largest sealed length (so an oversize
 *    blob is refused before any buffer is reserved), a private copy, then `checkSealedLength` on
 *    that copy, which is what is decrypted next: `sealed_length`. No caller view reaches the codec.
 * 3. HKDF from the account key (salt = the first 32 bytes, info = the AAD) to a non-extractable
 *    AES-GCM key, then decrypt (nonce = the next 12 bytes, AAD = the AAD, 128-bit tag). Any
 *    failure here is `seal_open` and nothing else, so an error never says which input was wrong.
 * 4. `checkPairPlaintext`: §5, the pending nonce, the served manifest digest and the passkey floor.
 *
 * Before step 1, the caller's own inputs are checked and captured, each property read once: the
 * account key's kind, that `sealed` is a plain `Uint8Array` (the codec reads only its
 * `byteLength`, so anything that can report another length or alias the caller's memory is
 * refused), that both IDs are primitive strings, and the nonce, digest and stored floor. The
 * nonce and both digests are copied into buffers this file allocates and the floor's generation
 * is kept, so changing the request object or its buffers while the open awaits Web Crypto changes
 * nothing it checks. Those are `input: <what>` errors, raised before any secret-dependent work.
 *
 * Nothing reads the plaintext before step 4 accepts it. Step 4 returns only whether the received
 * passkey floor replaces the stored one; the fields are then read from the accepted plaintext at
 * §5's fixed offsets, in the same synchronous turn, into fresh arrays, through views built from the
 * very `ArrayBuffer` Web Crypto returned (never through a typed array's `buffer` getter, which a
 * script could redefine). A
 * getter class in the WASM cost a shim and a drop path per field (#897, D511 size caps). The
 * JavaScript plaintext buffer is zeroed once step 4 returns or throws. The copy wasm-bindgen makes
 * in WASM memory for step 4 is freed without a wipe, and the returned fields are copies. That is
 * acceptable because an IXP1 holds no long-term secret: the nonce is single-use, and the anchor
 * and floors are integrity data (contract §5).
 *
 * This file has no WASM import. The extension passes the browser-peer module's exports as the
 * codec, and tests can pass a stand-in.
 */

import { ANCHOR_RECORD_BYTES, anchorFieldsAt, type AnchorRecordFields } from "./first-anchor";
import { byteLengthOf, DetachedBytesError, isPlainBytes, ownCopy, TooLongBytesError, wipe, type OwnBytes } from "./own-bytes";

/** The AAD's label (§6), before a zero byte and the two length-prefixed IDs. */
const PAIR_FLOOR_LABEL = "extension-pair-floor/v1";
/** The most bytes an ID may have (§6 check 1); so its length fits the one-byte prefix. */
const MAX_AAD_ID_BYTES = 128;
/**
 * The largest possible sealed length (contract §6 check 2: 47,482 bytes). Only the allocation
 * preflight uses it: the codec's `checkSealedLength` on the private copy still decides both
 * bounds, with the contract's reason.
 */
const MAX_SEALED_BYTES = 47_482;
/** Bytes of HKDF salt at the start of a sealed payload. */
const SALT_BYTES = 32;
/** Bytes of AES-GCM nonce after the salt. */
const NONCE_BYTES = 12;
/** Bytes of an account data key, the HKDF input key material. */
export const ACCOUNT_DEK_BYTES = 32;
/** Bytes of the extension's pending pairing nonce. */
const PAIR_NONCE_BYTES = 32;
/** Bytes of a passkey manifest digest (SHA-256). */
const PASSKEY_DIGEST_BYTES = 32;
/** Where an IXP1's big-endian u64 passkey generation starts: after "IXP1" and the nonce. */
const PASSKEY_GENERATION_AT = 4 + PAIR_NONCE_BYTES;
/** Where its 240-byte anchor record starts: after the generation and the passkey digest. */
const ANCHOR_AT = PASSKEY_GENERATION_AT + 8 + PASSKEY_DIGEST_BYTES;
/** Where its big-endian u16 vault count starts: after the anchor record. */
const VAULT_COUNT_AT = ANCHOR_AT + ANCHOR_RECORD_BYTES;
/** Bytes of one vault ID: "vault_" and 32 lowercase hex digits. */
const VAULT_ID_BYTES = 38;
/** Bytes of one vault floor entry: the ID and a big-endian u64. */
const VAULT_ENTRY_BYTES = VAULT_ID_BYTES + 8;

/**
 * The codec checks this file calls; the browser-peer WASM exports of the same names. Each throws
 * a string: a contract reason name (`"aad_id"`, `"nonce_mismatch"`, ...) or `"input: <what>"`.
 */
export interface PairCodec {
  /** §6 check 1: both IDs are 1 to 128 bytes of `A-Z a-z 0-9 _ . -`; else `aad_id`. */
  checkPairIds(userId: string, requestId: string): void;
  /** §6 check 2: the sealed bytes have a possible length. Reads only `byteLength`; copies nothing. */
  checkSealedLength(sealed: Uint8Array): void;
  /**
   * §6 checks 4 to 7 on the opened plaintext; true when the received passkey floor replaces the
   * stored one. The stored floor's two parts come together or not at all.
   */
  checkPairPlaintext(
    plaintext: Uint8Array,
    nonce: Uint8Array,
    passkeyDigest: Uint8Array,
    storedGeneration?: bigint,
    storedDigest?: Uint8Array,
  ): boolean;
}

/** One vault's version floor from a checked payload. */
export interface VaultFloor {
  /** The vault ID: "vault_" and 32 lowercase hex digits. */
  vaultId: string;
  /** The lowest envelope generation the extension may accept for it, exact. */
  minGeneration: bigint;
}

/** A pairing payload that passed every §6 check. Every array is a fresh copy. */
export interface OpenedPair {
  /** True when the received passkey floor replaces the stored one (§8). */
  takePasskeyFloor: boolean;
  /** The received passkey floor's generation, exact. Its digest is the served manifest's. */
  passkeyGeneration: bigint;
  /** The approver's anchor record; only this goes on to a tab. */
  anchorRecord: AnchorRecordFields;
  /** The approver's vault floors, ascending by ID as the payload lists them. */
  vaultFloors: VaultFloor[];
}

/** What the extension holds for one pending pairing request when its sealed payload arrives. */
export interface PairRequest {
  /** The signed-in user's ID, as the extension knows it. */
  userId: string;
  /** The ID of the pairing request the extension sent. */
  requestId: string;
  /** The 32-byte nonce the extension drew for this request. */
  nonce: Uint8Array;
  /** SHA-256 of the passkey manifest the server serves now. */
  passkeyDigest: Uint8Array;
  /** The passkey floor already stored, if any. */
  storedFloor?: { generation: bigint; digest: Uint8Array };
}

/**
 * A refused open. `reason` is the contract's reason name, or `"input: <what>"` when this side
 * passed something malformed (an account key that is not a non-extractable HKDF key, a nonce of
 * the wrong length).
 */
export class PairOpenError extends Error {
  /** The contract reason name, or `input: ...`. */
  readonly reason: string;

  /** Wrap `reason`. */
  constructor(reason: string) {
    super(`Pairing payload refused: ${reason}`);
    this.name = "PairOpenError";
    this.reason = reason;
  }
}

/** Turn whatever a codec call threw into a {@link PairOpenError}, keeping its reason text. */
function codecRefusal(error: unknown): PairOpenError {
  if (error instanceof PairOpenError) return error;
  const text = typeof error === "string" ? error : error instanceof Error ? error.message : String(error);
  return new PairOpenError(text);
}

/**
 * The seal's AAD, which is also its HKDF info (§6):
 * `"extension-pair-floor/v1" ‖ 0x00 ‖ len ‖ userId ‖ len ‖ requestId`.
 *
 * The codec checks both IDs first (`aad_id` otherwise), so only 1 to 128 ASCII bytes each reach
 * the encoder: each length fits its one-byte prefix and equals the string's length. The length
 * re-check below fails closed if a codec ever let more through.
 */
export function pairAad(pairCodec: Pick<PairCodec, "checkPairIds">, userId: string, requestId: string): Uint8Array<ArrayBuffer> {
  // Primitive strings only: a String object could convert one way for the codec and another for
  // the encoder.
  if (typeof userId !== "string" || typeof requestId !== "string") throw new Error("input: IDs are not strings");
  pairCodec.checkPairIds(userId, requestId);
  const encoder = new TextEncoder();
  const label = encoder.encode(PAIR_FLOOR_LABEL);
  const user = encoder.encode(userId);
  const request = encoder.encode(requestId);
  for (const id of [user, request]) {
    if (id.length === 0 || id.length > MAX_AAD_ID_BYTES) throw new Error("input: ID passed the codec with a bad length");
  }
  const aad = new Uint8Array(label.length + 3 + user.length + request.length);
  let at = 0;
  for (const part of [label, Uint8Array.of(0), Uint8Array.of(user.length), user, Uint8Array.of(request.length), request]) {
    aad.set(part, at);
    at += part.length;
  }
  return aad;
}

/**
 * {@link ownCopy} for this file's entry points: a detached source becomes a {@link PairOpenError}
 * with the same static `input:` text, never the platform's own error.
 */
function privateCopy(bytes: Uint8Array, maxLength?: number): OwnBytes {
  try {
    return ownCopy(bytes, maxLength);
  } catch (error) {
    if (error instanceof DetachedBytesError) throw new PairOpenError(error.message);
    // Over the limit on ownCopy's own measurement: the sealed blob is too long.
    if (error instanceof TooLongBytesError) throw new PairOpenError("sealed_length");
    throw error;
  }
}

/** Run one codec call; anything it throws becomes a {@link PairOpenError} with its reason. */
function codec<T>(call: () => T): T {
  try {
    return call();
  } catch (error) {
    throw codecRefusal(error);
  }
}

/**
 * Import the raw account data key for pairing as a non-extractable HKDF key that can only derive
 * keys. The caller zeroes `raw` afterwards; the key itself never leaves Web Crypto again.
 */
export async function importPairingDek(raw: Uint8Array<ArrayBuffer>): Promise<CryptoKey> {
  if (raw.byteLength !== ACCOUNT_DEK_BYTES) throw new PairOpenError("input: account key is not 32 bytes");
  return crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveKey"]);
}

/** Refuse an account key that could leak or could be used for anything but deriving the seal key. */
function checkDek(dek: CryptoKey): void {
  if (dek.algorithm.name !== "HKDF" || dek.extractable || !dek.usages.includes("deriveKey") || dek.usages.length !== 1) {
    throw new PairOpenError("input: account key must be a non-extractable HKDF key for deriveKey only");
  }
}

/** The request as {@link openPairSeal} captured it at entry: each property read once, bytes copied. */
interface CapturedRequest {
  /** The user ID, a primitive string. */
  readonly userId: string;
  /** The pairing request ID, a primitive string. */
  readonly requestId: string;
  /** A private copy of the 32-byte pending nonce. */
  readonly nonce: OwnBytes;
  /** A private copy of the served manifest digest. */
  readonly passkeyDigest: OwnBytes;
  /** The stored floor's generation and a private copy of its digest, or neither. */
  readonly storedGeneration: bigint | undefined;
  readonly storedDigest: OwnBytes | undefined;
}

/**
 * Refuse the caller's own inputs that are malformed, before any secret-dependent work, and capture
 * the request: every property is read exactly once, and the nonce and digests are copied.
 */
function captureInputs(dek: CryptoKey, sealed: unknown, request: PairRequest): CapturedRequest {
  checkDek(dek);
  if (!isPlainBytes(sealed)) throw new PairOpenError("input: sealed payload is not a plain Uint8Array");
  const { userId, requestId, nonce, passkeyDigest, storedFloor } = request;
  if (typeof userId !== "string" || typeof requestId !== "string") {
    throw new PairOpenError("input: IDs are not strings");
  }
  if (!isPlainBytes(nonce) || byteLengthOf(nonce) !== PAIR_NONCE_BYTES) {
    throw new PairOpenError("input: nonce is not 32 bytes");
  }
  if (!isPlainBytes(passkeyDigest) || byteLengthOf(passkeyDigest) !== PASSKEY_DIGEST_BYTES) {
    throw new PairOpenError("input: passkey digest is not 32 bytes");
  }
  let storedGeneration: bigint | undefined;
  let storedDigest: OwnBytes | undefined;
  if (storedFloor !== undefined) {
    const { generation, digest } = storedFloor;
    if (typeof generation !== "bigint" || !isPlainBytes(digest) || byteLengthOf(digest) !== PASSKEY_DIGEST_BYTES) {
      throw new PairOpenError("input: stored passkey floor is malformed");
    }
    storedGeneration = generation;
    storedDigest = privateCopy(digest);
  }
  const captured = { userId, requestId, nonce: privateCopy(nonce), passkeyDigest: privateCopy(passkeyDigest), storedGeneration, storedDigest };
  // The copies were measured again; a length that moved between the check and the copy is refused.
  if (
    captured.nonce.length !== PAIR_NONCE_BYTES ||
    captured.passkeyDigest.length !== PASSKEY_DIGEST_BYTES ||
    (storedDigest !== undefined && storedDigest.length !== PASSKEY_DIGEST_BYTES)
  ) {
    throw new PairOpenError("input: request bytes changed while being copied");
  }
  return captured;
}

/**
 * The fields of the IXP1 in the first `length` bytes of `buffer`, which the codec accepted, read
 * at §5's fixed offsets through constructor-made views of that buffer reference.
 *
 * @throws {Error} when `length` disagrees with the vault count; a caller bug.
 */
function pairFieldsAt(buffer: ArrayBuffer, length: number, takePasskeyFloor: boolean): OpenedPair {
  const view = new DataView(buffer, 0, length);
  const count = view.getUint16(VAULT_COUNT_AT);
  if (length !== VAULT_COUNT_AT + 2 + count * VAULT_ENTRY_BYTES) {
    throw new Error("input: pairing payload length does not match its vault count");
  }
  const vaultFloors: VaultFloor[] = [];
  const ascii = new TextDecoder("ascii");
  for (let i = 0; i < count; i += 1) {
    const at = VAULT_COUNT_AT + 2 + i * VAULT_ENTRY_BYTES;
    vaultFloors.push({
      vaultId: ascii.decode(new Uint8Array(buffer, at, VAULT_ID_BYTES)),
      minGeneration: view.getBigUint64(at + VAULT_ID_BYTES),
    });
  }
  return {
    takePasskeyFloor,
    passkeyGeneration: view.getBigUint64(PASSKEY_GENERATION_AT),
    anchorRecord: anchorFieldsAt(buffer, ANCHOR_AT),
    vaultFloors,
  };
}

/**
 * Read the fields of an IXP1 the codec has already accepted (contract §5), at its fixed offsets,
 * into fresh arrays, from a private copy. It checks nothing beyond what it needs not to read out
 * of bounds: only call it on bytes `checkPairPlaintext` accepted.
 *
 * @throws {Error} when `ixp1` is not a plain `Uint8Array`, or is shorter or longer than its own
 * vault count says; a caller bug.
 */
export function readPairPayload(ixp1: Uint8Array, takePasskeyFloor: boolean): OpenedPair {
  if (!isPlainBytes(ixp1)) throw new Error("input: pairing payload is not a plain Uint8Array");
  // Only a real boolean is passed through: a returned field must never be a caller object.
  if (typeof takePasskeyFloor !== "boolean") throw new Error("input: takePasskeyFloor is not a boolean");
  const own = ownCopy(ixp1);
  return pairFieldsAt(own.buffer, own.length, takePasskeyFloor);
}

/**
 * Open `sealed` for `request` with the account key `dek`, in §6's order (see the module doc), and
 * return the checked payload's fields.
 *
 * `dek` comes from {@link importPairingDek}. `sealed` must be a plain `Uint8Array`. Right after
 * its length preflight, in the same synchronous turn, it is copied into a buffer this file
 * allocates, through the typed-array `set` captured at load, which reads the internal slots. The
 * codec checks the copy's length, and step 3 reads only constructor-made views of that buffer
 * reference (never `subarray`, which would look up species, nor `.buffer`). So step 3 decrypts a buffer
 * only this function holds, of a checked length, whatever the caller does with its own buffer
 * after the call.
 *
 * @throws {PairOpenError} with the first failing check's reason.
 */
export async function openPairSeal(
  pairCodec: PairCodec,
  dek: CryptoKey,
  sealed: Uint8Array,
  request: PairRequest,
): Promise<OpenedPair> {
  // Every request property is read once here; later steps use only these captured values.
  const { userId, requestId, nonce, passkeyDigest, storedGeneration, storedDigest } = captureInputs(dek, sealed, request);
  // 1. The AAD from this request's own IDs.
  const aad = codec(() => pairAad(pairCodec, userId, requestId));
  // 2. The length. A preflight with the trusted getter refuses an oversize blob before any buffer
  // is reserved; then the copy is taken in the same synchronous turn into a buffer this file
  // allocates, and the codec checks that copy's length (both bounds). The caller's view never
  // reaches the codec. Step 3 reads only views of that buffer reference, which no one else holds,
  // so the caller cannot change what is decrypted or how much of it there is.
  if (byteLengthOf(sealed) > MAX_SEALED_BYTES) throw new PairOpenError("sealed_length");
  // The limit again, on the copy's own measurement: a growable shared source that grew after the
  // preflight cannot make the copy reserve more than the limit.
  const own = privateCopy(sealed, MAX_SEALED_BYTES);
  codec(() => pairCodec.checkSealedLength(own.bytes));
  // The three parts as views built by the constructor over that buffer: `subarray` would look up
  // species, and `.buffer` is a getter a script could redefine.
  const salt = new Uint8Array(own.buffer, 0, SALT_BYTES);
  const iv = new Uint8Array(own.buffer, SALT_BYTES, NONCE_BYTES);
  const body = new Uint8Array(own.buffer, SALT_BYTES + NONCE_BYTES, own.length - SALT_BYTES - NONCE_BYTES);
  // 3. The platform's HKDF and AES-GCM. Every failure is `seal_open`.
  // The plaintext's own ArrayBuffer, as Web Crypto returned it, and a view of all of it.
  let plainBuffer: ArrayBuffer;
  let plaintext: Uint8Array<ArrayBuffer>;
  try {
    const key = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt, info: aad },
      dek,
      { name: "AES-GCM", length: 256 },
      false,
      ["decrypt"],
    );
    plainBuffer = await crypto.subtle.decrypt(
      {
        name: "AES-GCM",
        iv,
        additionalData: aad,
        tagLength: 128,
      },
      key,
      body,
    );
    plaintext = new Uint8Array(plainBuffer);
  } catch {
    throw new PairOpenError("seal_open");
  }
  // 4. §5 and the expectations captured at entry; nothing reads the plaintext before this accepts
  // it. The fields are read in the same synchronous turn, before the wipe, from the buffer Web
  // Crypto returned and the length measured here.
  try {
    const length = byteLengthOf(plaintext);
    const take = codec(() =>
      pairCodec.checkPairPlaintext(plaintext, nonce.bytes, passkeyDigest.bytes, storedGeneration, storedDigest?.bytes),
    );
    return pairFieldsAt(plainBuffer, length, take === true);
  } finally {
    wipe(plaintext);
  }
}
