// SPDX-License-Identifier: AGPL-3.0-only
/** Shared port messages for the product tab, isolated content script, and extension worker. */
import { MAX_FRAME_LEN } from "../../../packages/protocol/src/codec";

/** Protocol marker used by the top-frame sender and receiver. */
export const EXTENSION_CHANNEL = "infraternal-browser-peer";

/** Upper bound for the binary mux frame, including its two unsigned varint headers. */
const MAX_MUX_BYTES = MAX_FRAME_LEN + 10;

/** An opaque scoped admission ticket received by the product from the signed-in server. */
export const isTicket = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-]{32,1024}$/.test(value);

/** The installation identifier is opaque and separate from the account identifier. */
export const isProfileId = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(value);

/** Borrow the native getter to check a buffer from another browser realm without copying it. */
const getBufferLength = Object.getOwnPropertyDescriptor(ArrayBuffer.prototype, "byteLength")!.get!;

/** Reject empty or oversized buffers and objects that only claim to have a byte length. */
export function isMuxBuffer(value: unknown): value is ArrayBuffer {
  try {
    const length: number = getBufferLength.call(value);
    return length > 0 && length <= MAX_MUX_BYTES;
  } catch {
    return false;
  }
}

/** Turn untrusted port payloads into a record for individual field validation. */
export const record = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null ? value as Record<string, unknown> : undefined;

/** Parse a deployment origin without accepting userinfo, paths, or non-TLS endpoints. */
export function deploymentOrigin(input: string): string {
  const url = new URL(input);
  if (url.protocol !== "https:" || url.username || url.password || url.href !== url.origin + "/") {
    throw new Error("Enter one HTTPS deployment origin");
  }
  return url.origin;
}

/** Browser host permission patterns do not take a port, so the receiver still checks the exact origin. */
export function hostPattern(origin: string): string {
  return `https://${new URL(origin).hostname}/*`;
}
