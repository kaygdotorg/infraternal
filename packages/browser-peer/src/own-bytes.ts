// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Private copies of caller bytes for the first-anchor and pairing pages (#897 FA2).
 *
 * After the codec accepts some bytes, the page reads fields from them. Those reads must see
 * exactly the bytes the codec checked. A typed array's `buffer`, `byteLength`, `set` and `fill`
 * are realm properties any script in the page can redefine, so code that calls them after a check
 * can be handed other storage or another length than the codec saw.
 *
 * So this module:
 * - captures the typed-array `byteLength` getter, `set` and `fill`, and `Reflect.apply`, once at
 *   load (these are intrinsics the module trusts as loaded, before any caller code runs);
 * - copies caller bytes into an `ArrayBuffer` it allocates itself, and hands back that buffer
 *   reference, the length it measured, and a view over it.
 *
 * Callers pass that view to the codec and build every later view or `DataView` from the returned
 * buffer and length with constructors, which read internal slots. Nothing calls `.buffer` or
 * `.byteLength` again after a check, and no caller view reaches the codec.
 *
 * Assumption: the realm and the wasm-bindgen glue are trusted. The glue copies each byte argument
 * into WASM memory with the realm's own typed-array methods, and these captures run when this
 * module is evaluated, so code that ran earlier in the same realm is outside what this module
 * defends.
 *
 * Shared memory: a source over a `SharedArrayBuffer` is copied, never aliased, but the copy is
 * not an atomic snapshot. Another thread writing to it during the copy decides which of its bytes
 * land in the copy; whatever lands there is what the codec checks and the page reads. A source over
 * growable shared memory is measured once: {@link ownCopy} enforces its limit on that one
 * measurement before it allocates, and a source that grows or shrinks during the copy is refused
 * with the static input error, never the platform's.
 */

/** `Reflect.apply` as loaded. */
const apply = Reflect.apply;
/** The shared typed-array prototype, where `byteLength`, `set` and `fill` live. */
const typedArrayPrototype: object = Object.getPrototypeOf(Uint8Array.prototype);
/** The typed-array `byteLength` getter as loaded; it throws for anything but a typed array. */
const byteLengthGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, "byteLength")?.get;
/** The typed-array `set` method as loaded. */
const setMethod = Uint8Array.prototype.set;
/** The typed-array `fill` method as loaded. */
const fillMethod = Uint8Array.prototype.fill;
/**
 * The typed-array `Symbol.toStringTag` getter as loaded. It reads the internal
 * `[[TypedArrayName]]` slot, so it names a view's real kind whatever its prototype says, and gives
 * `undefined` for anything that is not a typed array (a `DataView`, a Proxy, a buffer).
 */
const tagGetter = Object.getOwnPropertyDescriptor(typedArrayPrototype, Symbol.toStringTag)?.get;

if (byteLengthGetter === undefined || tagGetter === undefined) throw new Error("typed arrays have no byteLength or tag getter");
/** The `byteLength` getter, now known to exist. */
const trustedByteLength: () => number = byteLengthGetter;
/** The `Symbol.toStringTag` getter, now known to exist; the brand check calls it. */
const trustedTag: () => string | undefined = tagGetter;

/**
 * Bytes that cannot be copied: their buffer was detached (transferred) after the caller made the
 * view. The message is static and carries none of the caller's bytes.
 */
export class DetachedBytesError extends Error {
  /** One of the two fixed `input:` texts: detached, or changed during the copy. */
  constructor(message: typeof DETACHED | typeof CHANGED = DETACHED) {
    super(message);
    this.name = "DetachedBytesError";
  }
}

/** The fixed text for a detached source. */
const DETACHED = "input: bytes are detached";
/** The fixed text for a source whose length changed while it was copied (growable shared memory). */
const CHANGED = "input: bytes changed during the copy";

/** Thrown by {@link ownCopy} when the source is longer than the caller's limit; no caller bytes in it. */
export class TooLongBytesError extends Error {
  /** The fixed `input:` text. */
  constructor() {
    super("input: bytes are too long");
    this.name = "TooLongBytesError";
  }
}

/** A private copy: a buffer only the caller of {@link ownCopy} holds, its length, and a view of all of it. */
export interface OwnBytes {
  /** The buffer this module allocated. Build later views and `DataView`s from this reference. */
  readonly buffer: ArrayBuffer;
  /** Its length, measured once with the trusted getter. */
  readonly length: number;
  /** A constructor-made view of the whole buffer, for the codec. */
  readonly bytes: Uint8Array<ArrayBuffer>;
}

/**
 * Whether `value` is a plain `Uint8Array` of this realm:
 * - a real typed array (`ArrayBuffer.isView` is false for a Proxy, which forwards `instanceof`,
 *   the prototype and own-property lookups to its target and could answer anything else);
 * - whose internal kind is `Uint8Array`, read through the tag getter captured at load: a
 *   `DataView`, `Uint16Array`, `Int8Array` or `Uint8ClampedArray` whose prototype was set to
 *   `Uint8Array.prototype` passes every prototype test but not this one;
 * - not a subclass, a raw `ArrayBuffer` or `SharedArrayBuffer`, a `DataView` or another kind of
 *   view;
 * - with no own `byteLength`, `length`, `buffer` or `constructor` that could differ from its real
 *   slots.
 */
export function isPlainBytes(value: unknown): value is Uint8Array {
  return (
    ArrayBuffer.isView(value) &&
    apply(trustedTag, value, []) === "Uint8Array" &&
    value instanceof Uint8Array &&
    Object.getPrototypeOf(value) === Uint8Array.prototype &&
    !Object.hasOwn(value, "byteLength") &&
    !Object.hasOwn(value, "length") &&
    !Object.hasOwn(value, "buffer") &&
    !Object.hasOwn(value, "constructor")
  );
}

/** The real byte length of a typed array, through the getter captured at load. */
export function byteLengthOf(bytes: Uint8Array): number {
  return apply(trustedByteLength, bytes, []);
}

/**
 * Copy `bytes` (a plain `Uint8Array`; check with {@link isPlainBytes} first) into a buffer this
 * function allocates. The copy runs through the `set` captured at load, which reads the source's
 * internal slots, so a source backed by shared memory is copied, never aliased.
 *
 * `maxLength`, when given, is enforced on the one measurement this function takes, before it
 * allocates: a source that grows after a caller's own preflight cannot make it reserve more.
 *
 * @throws {TooLongBytesError} when the measured length is over `maxLength`.
 * @throws {DetachedBytesError} when the source's buffer is detached, or its length changed during
 * the copy (growable shared memory); never the native error.
 */
export function ownCopy(bytes: Uint8Array, maxLength = Number.POSITIVE_INFINITY): OwnBytes {
  const length = byteLengthOf(bytes);
  if (length > maxLength) throw new TooLongBytesError();
  const buffer = new ArrayBuffer(length);
  const view = new Uint8Array(buffer, 0, length);
  try {
    apply(setMethod, view, [bytes]);
  } catch {
    // `set` throws here only when the source no longer fits the target it was measured for: it was
    // detached, or its growable shared buffer changed length between the measurement and the copy.
    throw new DetachedBytesError(byteLengthOf(bytes) === 0 ? DETACHED : CHANGED);
  }
  return { buffer, length, bytes: view };
}

/** Zero `bytes` through the `fill` captured at load. */
export function wipe(bytes: Uint8Array): void {
  apply(fillMethod, bytes, [0]);
}
