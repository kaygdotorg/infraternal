// SPDX-License-Identifier: AGPL-3.0-only
/** Shared port messages for the product tab, isolated content script, and extension worker. */
import { MAX_FRAME_LEN } from "../../../packages/protocol/src/codec";

/** Protocol marker used by the top-frame sender and receiver. */
export const EXTENSION_CHANNEL = "infraternal-browser-peer";

/**
 * The port name a content script uses to ask the worker which server is chosen (#830). The worker answers only a page
 * of that very server, and only with its origin: the choice itself lives in the extension's own database, which a
 * content script cannot open (docs/design/extension-auth.md Appendix C).
 */
export const CHOICE_QUERY = "infraternal-browser-peer-choice";

/**
 * The port name an extension page (the setup page) opens to tell the worker that the chosen server changed (#830). The
 * port carries no data: the worker reads the choice again from the extension's database. The worker ignores this name
 * from anything that is not an extension page, so a page script cannot make it drop the link.
 */
export const CHOICE_NOTICE = "infraternal-browser-peer-choice-changed";

/** Upper bound for the binary mux frame, including its two unsigned varint headers. */
const MAX_MUX_BYTES = MAX_FRAME_LEN + 10;

/** One logout can name at most the profiles in one account. */
export const MAX_REVOKED_PROFILES = 64;

/** An opaque scoped admission ticket received by the product from the signed-in server. */
export const isTicket = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-]{32,1024}$/.test(value);

/** The installation identifier is opaque and separate from the account identifier. */
export const isProfileId = (value: unknown): value is string =>
  typeof value === "string" && /^[A-Za-z0-9_-]{16,64}$/.test(value);

/**
 * A host or terminal session id as the server writes it: a lower-case UUID. The opener puts it in a request body and
 * signs it, so anything else (upper case, path pieces) is refused here rather than normalised.
 */
export const isUuid = (value: unknown): value is string =>
  typeof value === "string" && /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(value);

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

/** The first message on a product port. Rebuild it before crossing into the extension. */
export type Request =
  | { type: "status" }
  | { type: "identity"; staleId?: string }
  | { type: "pause" | "signed-out"; id?: string; ids?: never }
  | { type: "signed-out"; ids: readonly string[]; id?: never }
  | { type: "resume"; id: string }
  /** Disconnect this browser: forget the link key and give back the server's host access (#784). */
  | { type: "disconnect"; id: string; ids?: never }
  | { type: "redeem"; ticket: string }
  | { type: "open"; id: string; ticket: string; host: string; session?: string };

/** Only recognized, size-checked fields cross the page and worker boundary. */
export function readRequest(value: unknown): Request | undefined {
  const input = record(value);
  switch (input?.type) {
    case "status":
      return { type: "status" };
    case "identity":
      if (input.staleId === undefined) return { type: "identity" };
      if (isProfileId(input.staleId)) return { type: "identity", staleId: input.staleId };
      return;
    case "pause":
    case "signed-out":
      if (input.ids !== undefined) {
        if (input.type === "signed-out" && input.id === undefined && Array.isArray(input.ids) &&
          input.ids.length > 0 && input.ids.length <= MAX_REVOKED_PROFILES && input.ids.every(isProfileId)) {
          return { type: "signed-out", ids: input.ids.slice() };
        }
        return;
      }
      if (input.id === undefined) return { type: input.type };
      if (isProfileId(input.id)) return { type: input.type, id: input.id };
      return;
    case "resume":
    case "disconnect":
      if (isProfileId(input.id)) return { type: input.type, id: input.id };
      return;
    case "redeem":
      if (isTicket(input.ticket)) return { type: input.type, ticket: input.ticket };
      return;
    case "open":
      // A terminal names the host it runs on, and a session only when it re-attaches one (#784 U7a).
      if (!isProfileId(input.id) || !isTicket(input.ticket) || !isUuid(input.host)) return;
      if (input.session === undefined) return { type: input.type, id: input.id, ticket: input.ticket, host: input.host };
      if (isUuid(input.session)) {
        return { type: input.type, id: input.id, ticket: input.ticket, host: input.host, session: input.session };
      }
  }
}

/** Stop work has its own capacity so a burst of ordinary requests cannot hold it back. */
export function requestLane(request: Request): "stop" | "terminal" | "control" {
  if (request.type === "pause" || request.type === "signed-out" || request.type === "disconnect") return "stop";
  return request.type === "open" ? "terminal" : "control";
}

/** Parse a deployment origin without accepting userinfo, paths, or non-TLS endpoints. */
export function deploymentOrigin(input: string): string {
  const url = new URL(input);
  if (url.protocol !== "https:" || url.username || url.password || url.href !== url.origin + "/") {
    throw new Error("Enter one HTTPS deployment origin");
  }
  return url.origin;
}

/** Firefox requires a host-only pattern. Chromium can constrain the browser grant to one port. */
export function hostPattern(origin: string, exactPort = false): string {
  const url = new URL(origin);
  return `https://${url.hostname}${exactPort ? ":" + (url.port || "443") : ""}/*`;
}

/**
 * Reads an address the way a person types it: "ssh.example.org", "https://ssh.example.org/", or a full page address
 * such as a Settings link. Returns the exact HTTPS origin, or undefined for anything that is not an HTTPS server.
 */
export function parseServerAddress(input: string): string | undefined {
  const text = input.trim();
  if (!text) return undefined;
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(text) ? text : `https://${text}`);
    return url.protocol === "https:" && !url.username && !url.password ? deploymentOrigin(url.origin + "/") : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The server address the toolbar passed to the setup page in its hash (`setup.html#<origin>`), or "" when there is none
 * or it is malformed. A bad escape (`#%E0`) must not stop the setup page: `decodeURIComponent` throws on it.
 */
export function suggestedServer(hash: string): string {
  let text: string;
  try { text = decodeURIComponent(hash.replace(/^#/, "")); } catch { return ""; }
  return text ? parseServerAddress(text) ?? "" : "";
}
