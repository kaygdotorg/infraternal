// SPDX-License-Identifier: AGPL-3.0-only
/**
 * How the web app's Secrets source reaches the hosts that store vaults (#830, D495): the owner actions of one host, named and
 * shaped as `secrets-owner-actions.ts` says (contracts/secrets.md §4a).
 *
 * Everything that crosses here is ciphertext or opaque. A vault's file is sealed by the vault module, and its name is inside
 * it. Its key wrap is sealed under the account key. The write proof and write key are a signature and a public key (D495 Q6).
 * The server that relays a call sees which host and which vault id, never a name or a value (D491).
 *
 * {@link createConnectionTransport} runs the owner actions over the signed-in connection, in chunks that keep every call
 * inside the 8 KiB action limit (contracts/secrets.md §8). Tests run it against `apps/tracer/test/secrets-host-double.ts`,
 * a double of the hosts with the contract's exact shapes and rules.
 *
 * Every reply is checked before it is used, and a reply that breaks a rule is refused, never repaired (#830, P2-2): its vault
 * id; its counts; a chunk's text length before it is decoded, and that it is canonical base64url; the file size the first
 * chunk names (above 0, at most what a host keeps); that `done` is true exactly at the end; that a file's generation is never
 * below what this device has seen and never goes back while it is read; that a listed or read vault is a stored one
 * (generation 1 up, a listed size 1 up to what a host keeps); that a wrap or key fits its limit in UTF-8 bytes; and on a
 * write, each chunk's vault id, byte count and commit flag, and the receipt's vault, generation, digest and flags.
 *
 * What is not checked here, and why: a chunk of a stored file carries no write key in the contract
 * (`GetChunkResponse`), so there is nothing to compare across chunks. The write key comes from the list or the head, and the
 * source compares it with the key the vault key makes on every open (`secrets-vault-source.ts`).
 */
import {
  CREATE_CHUNK_BYTES, MAX_SERIALIZED_ENVELOPE_BYTES, MAX_VAULT_CHUNK_BYTES, MAX_WRAP_BYTES, ROLE_STATUS_ACTION,
  VAULT_OWNER_GET_CHUNK_ACTION, VAULT_OWNER_HEAD_ACTION, VAULT_OWNER_LIST_ACTION, VAULT_OWNER_PUT_CHUNK_ACTION,
  type OwnerGetChunkRequest, type OwnerListRequest, type OwnerPutChunkRequest, type OwnerVaultEntry, type OwnerVaultHead,
  type OwnerVaultList, type OwnerVaultRequest,
} from "./secrets-owner-actions";

/** A vault's stored file as read: the JSON text and the generation the host said it is. */
export interface StoredVault {
  /** The sealed file, as JSON text. */
  readonly envelope: string;
  /** The committed generation the host reported for these bytes. */
  readonly generation: number;
}

/** What a write proves. The key and wrap go only with a create (expected generation 0). */
export interface WriteProof {
  /** Signature over the write (base64url), from `vaultWriteProof` or, on a create, `vaultCreateProof`. */
  readonly writeProof: string;
  /** The vault's public write key (base64url); a create only. */
  readonly writePublicKey?: string;
  /** The vault key wrap, as the exact JSON text the create proof signed; a create only. */
  readonly wrap?: string;
}

/** The storing host refused a write because the vault moved on: another device wrote first. Nothing was stored. */
export class StaleGeneration extends Error {
  /** A refusal; `current` is the host's generation when it said. */
  constructor(readonly current?: number) { super("the vault changed on another device"); this.name = "StaleGeneration"; }
}

/** The owner actions of the hosts that store vaults. Every method rejects when the host cannot answer or its reply breaks a rule. */
export interface SecretsTransport {
  /** True when `hostId` stores vaults (its `secrets` role is on). */
  roleEnabled(hostId: string): Promise<boolean>;
  /** One page of the vaults `hostId` keeps, after `after` (the previous page's `next`). */
  list(hostId: string, after?: string): Promise<OwnerVaultList>;
  /** A vault's head on `hostId`. */
  head(hostId: string, vaultId: string): Promise<OwnerVaultHead>;
  /**
   * A vault's stored file on `hostId`. Rejects {@link RolledBack} as soon as a chunk names a generation below `minGeneration`
   * (the newest this device has seen), or below the generation an earlier chunk of the same read named.
   */
  get(hostId: string, vaultId: string, minGeneration: number): Promise<StoredVault>;
  /**
   * Stores `envelope` when the vault is still at `expectedGeneration`. A refusal rejects {@link StaleGeneration} when the
   * host is ahead (another device wrote first) and {@link RolledBack} when it is behind (it lost or undid a generation).
   */
  put(hostId: string, vaultId: string, expectedGeneration: number, envelope: string, proof: WriteProof): Promise<void>;
}

/** A host answered with an older copy of a vault than this device has seen, or than it named a moment before. Refused at once. */
export class RolledBack extends Error {
  /** A refusal for `vaultId`. */
  constructor(readonly vaultId: string) { super("the host answered with an older copy of the vault"); this.name = "RolledBack"; }
}

/** A vault id as the host makes them: `vault_` and 32 lowercase hex digits. */
export const VAULT_ID = /^vault_[0-9a-f]{32}$/;

/** Most chunks one file may take, from the host's file limit. */
const MAX_CHUNKS = Math.ceil(MAX_SERIALIZED_ENVELOPE_BYTES / MAX_VAULT_CHUNK_BYTES);
/** How many times a read starts over when the vault moves on between its chunks. */
const READ_ATTEMPTS = 3;
/** Most base64url characters one chunk's `data_b64` may hold: 4,096 bytes encode to 5,462 characters. */
const MAX_CHUNK_TEXT = Math.ceil((MAX_VAULT_CHUNK_BYTES * 4) / 3);

/**
 * A function that runs one owner action on one host through the server's relay, as `MuxConnection.call` runs an action.
 * `input` is exactly the contract's input; the relay is told the host apart from it, so nothing is added to a shape the host
 * checks with `deny_unknown_fields`.
 */
export type CallAction = (actionId: string, input: Record<string, unknown>) => Promise<Record<string, unknown>>;

/**
 * The call the relay takes: `{host_id, input}`. The relay routes by `host_id` and hands `input` to the host unchanged. The
 * relay itself is not built yet (#830): until it is, the server refuses these calls and Secrets reports unavailable.
 */
const routed = <T extends object>(hostId: string, input: T): Record<string, unknown> => ({ host_id: hostId, input });

/** Unpadded base64url of `bytes`. */
function toBase64url(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

/** The bytes of unpadded, canonical base64url text of at most `maxText` characters; throws on anything else. */
function fromBase64url(text: unknown, maxText: number): Uint8Array {
  // The length is checked before anything is decoded, so an oversized reply is refused without being read.
  if (typeof text !== "string" || text.length > maxText || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) throw new Error("a chunk is not base64url");
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const bytes = Uint8Array.from(binary, (char) => char.charCodeAt(0));
  // One text per byte string: stray low bits in the last character would let two texts name the same bytes.
  if (toBase64url(bytes) !== text) throw new Error("a chunk is not canonical base64url");
  return bytes;
}

/** A whole number from 0 up, or a thrown reason: replies are checked, not trusted. */
function count(value: unknown, what: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) throw new Error(`the reply's ${what} is not a count`);
  return value;
}

/**
 * A generation a stored vault can have: 1 up. Generation 0 is "no file yet" (a create expects it), so a host that lists or
 * serves a file at 0 is not describing a stored vault.
 */
function storedGeneration(value: unknown): number {
  const generation = count(value, "generation");
  if (generation < 1) throw new Error("the reply names a vault that was never stored");
  return generation;
}

/** A string or null from a reply, refused when it is neither or longer than `max` bytes in UTF-8 (the host's own measure). */
function optionalText(value: unknown, what: string, max: number): string | null {
  if (value === null) return null;
  // A UTF-16 length undercounts any text beyond ASCII up to threefold; the limit is the host's, in bytes.
  if (typeof value !== "string" || value.length > max || new TextEncoder().encode(value).byteLength > max) throw new Error(`the reply's ${what} is not text`);
  return value;
}

/** A stored vault's size in bytes: 1 up to what a host keeps, so a listed size is never a reason to fetch more than that. */
function storedSize(value: unknown): number {
  const size = count(value, "size");
  if (size < 1 || size > MAX_SERIALIZED_ENVELOPE_BYTES) throw new Error("the reply's size is outside what a vault may be");
  return size;
}

/** Checks one vault entry of a list page. */
function entryOf(value: unknown): OwnerVaultEntry {
  const entry = value as Record<string, unknown> | null;
  if (!entry || typeof entry !== "object" || typeof entry.vault_id !== "string" || !VAULT_ID.test(entry.vault_id)) throw new Error("the list names a vault id the host cannot make");
  return {
    vault_id: entry.vault_id,
    generation: storedGeneration(entry.generation),
    size: storedSize(entry.size),
    write_public_key: optionalText(entry.write_public_key, "write key", 64),
    wrap: optionalText(entry.wrap, "wrap", MAX_WRAP_BYTES),
  };
}

/**
 * A transport over the server-relayed owner actions. `call` is `MuxConnection.call`.
 */
export function createConnectionTransport(call: CallAction): SecretsTransport {
  /** Reads the whole file, chunk by chunk; starts over when it moves on between chunks and refuses one that goes back. */
  async function read(hostId: string, vaultId: string, minGeneration: number): Promise<StoredVault> {
    let floor = count(minGeneration, "floor");
    for (let attempt = 0; attempt < READ_ATTEMPTS; attempt += 1) {
      const parts: Uint8Array[] = [];
      let offset = 0;
      let generation: number | undefined;
      let total: number | undefined;
      let moved = false;
      for (let chunk = 0; chunk < MAX_CHUNKS; chunk += 1) {
        const input: OwnerGetChunkRequest = { vault_id: vaultId, offset, max_bytes: MAX_VAULT_CHUNK_BYTES };
        const reply = await call(VAULT_OWNER_GET_CHUNK_ACTION, routed(hostId, input));
        if (reply.vault_id !== vaultId) throw new Error("the reply names another vault");
        const at = storedGeneration(reply.generation);
        const size = count(reply.total_bytes, "size");
        // Older than this device has seen, or than an earlier chunk said: a rollback, refused without reading on.
        if (at < floor) throw new RolledBack(vaultId);
        if (generation === undefined) {
          if (size === 0 || size > MAX_SERIALIZED_ENVELOPE_BYTES) throw new Error("the reply's size is outside what a vault may be");
          generation = at; total = size; floor = at;
        } else if (at !== generation || size !== total) { moved = true; break; }
        if (count(reply.offset, "offset") !== offset) throw new Error("the reply starts at another offset");
        const bytes = fromBase64url(reply.data_b64, MAX_CHUNK_TEXT);
        if (bytes.byteLength > MAX_VAULT_CHUNK_BYTES || offset + bytes.byteLength > size) throw new Error("the reply is larger than asked");
        if (!bytes.byteLength) throw new Error("the reply is empty before the end");
        parts.push(bytes);
        offset += bytes.byteLength;
        const done = offset === size;
        if (reply.done !== done) throw new Error("the reply's end does not match its size");
        if (done) {
          const whole = new Uint8Array(size);
          let filled = 0;
          for (const part of parts) { whole.set(part, filled); filled += part.byteLength; }
          return { envelope: new TextDecoder("utf-8", { fatal: true }).decode(whole), generation: at };
        }
      }
      if (!moved) throw new Error("the file has more chunks than a vault may");
    }
    throw new Error("the vault kept changing while it was read");
  }

  /** The head of a vault, checked. */
  async function head(hostId: string, vaultId: string): Promise<OwnerVaultHead> {
    const input: OwnerVaultRequest = { vault_id: vaultId };
    const reply = await call(VAULT_OWNER_HEAD_ACTION, routed(hostId, input));
    if (reply.vault_id !== vaultId) throw new Error("the reply names another vault");
    return {
      vault_id: vaultId,
      generation: count(reply.generation, "generation"),
      ciphertext_sha256: optionalText(reply.ciphertext_sha256, "digest", 64),
      write_public_key: optionalText(reply.write_public_key, "write key", 64),
      wrap: optionalText(reply.wrap, "wrap", MAX_WRAP_BYTES),
    };
  }

  return {
    async roleEnabled(hostId) {
      const reply = await call(ROLE_STATUS_ACTION, routed(hostId, {}));
      return reply.role_enabled === true;
    },
    async list(hostId, after) {
      const input: OwnerListRequest = after ? { after } : {};
      const reply = await call(VAULT_OWNER_LIST_ACTION, routed(hostId, input));
      if (!Array.isArray(reply.vaults)) throw new Error("the reply has no vault list");
      const vaults = reply.vaults.map(entryOf);
      // In vault id order, strictly after the cursor: a host cannot list one vault twice or loop the pages.
      let last = after ?? "";
      for (const entry of vaults) { if (entry.vault_id <= last) throw new Error("the list is out of order"); last = entry.vault_id; }
      const next = reply.next === null ? null : typeof reply.next === "string" && reply.next === vaults.at(-1)?.vault_id ? reply.next : undefined;
      if (next === undefined) throw new Error("the list's cursor is not its last vault");
      return { vaults, next };
    },
    head,
    get: read,
    async put(hostId, vaultId, expectedGeneration, envelope, proof) {
      const bytes = new TextEncoder().encode(envelope);
      const sealed = JSON.parse(envelope) as { request_id?: unknown; ciphertext_sha256?: unknown };
      const requestId = sealed.request_id;
      if (typeof requestId !== "string" || !bytes.byteLength || bytes.byteLength > MAX_SERIALIZED_ENVELOPE_BYTES) throw new Error("the sealed file is not one the module made");
      const create = expectedGeneration === 0;
      if (create && (!proof.writePublicKey || !proof.wrap || new TextEncoder().encode(proof.wrap).byteLength > MAX_WRAP_BYTES)) throw new Error("a create needs its write key and wrap");
      // A create's final chunk also carries the wrap, so a create goes in smaller chunks (contracts/secrets.md §4a).
      const size = create ? CREATE_CHUNK_BYTES : MAX_VAULT_CHUNK_BYTES;
      for (let offset = 0; offset < bytes.byteLength; offset += size) {
        const slice = bytes.subarray(offset, offset + size);
        const last = offset + slice.byteLength === bytes.byteLength;
        const input: OwnerPutChunkRequest = {
          vault_id: vaultId, expected_generation: expectedGeneration, request_id: requestId, total_bytes: bytes.byteLength,
          offset, data_b64: toBase64url(slice), write_proof: proof.writeProof,
          ...(create ? { write_public_key: proof.writePublicKey! } : {}),
          ...(create && last ? { wrap: proof.wrap! } : {}),
        };
        let reply: Record<string, unknown>;
        try {
          reply = await call(VAULT_OWNER_PUT_CHUNK_ACTION, routed(hostId, input));
        } catch (error) {
          // Every refusal reads the same (contracts/secrets.md §4a), so the head says whether another device wrote first.
          const now = await head(hostId, vaultId).catch(() => undefined);
          // Ahead: another device wrote first. Behind what this write replaced: the host lost or undid a generation this
          // device already saw, which is a rollback, never "changed on another device".
          if (now && now.generation > expectedGeneration) throw new StaleGeneration(now.generation);
          if (now && now.generation < expectedGeneration) throw new RolledBack(vaultId);
          throw error;
        }
        if (reply.vault_id !== vaultId) throw new Error("the reply names another vault");
        if (count(reply.received_bytes, "received bytes") !== offset + slice.byteLength) throw new Error("the host kept another number of bytes");
        if (reply.committed !== last) throw new Error(last ? "the host did not keep the file" : "the host kept the file before its end");
        if (last) {
          const receipt = reply.receipt as Record<string, unknown> | undefined;
          if (!receipt || receipt.vault_id !== vaultId || receipt.generation !== expectedGeneration + 1) throw new Error("the host's receipt is not for this write");
          // The digest the host stored is the one this file carries (SHA-256 of its decoded ciphertext, contracts/secrets.md
          // §3), so the receipt is for these bytes and not for some other file at the same generation.
          if (typeof sealed.ciphertext_sha256 !== "string" || receipt.ciphertext_sha256 !== sealed.ciphertext_sha256) throw new Error("the host's receipt names other bytes");
          if (typeof receipt.idempotent_retry !== "boolean" || typeof receipt.durable !== "boolean") throw new Error("the host's receipt is not a receipt");
        }
      }
    },
  };
}
