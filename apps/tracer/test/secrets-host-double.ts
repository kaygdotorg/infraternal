// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A test double of the hosts that store vaults, answering the owner actions with exactly the contract's shapes
 * (contracts/secrets.md §4a and §8, `crates/plugins/secrets/src/owner.rs`), behind a relay call of `{host_id, input}`.
 *
 * It keeps the host's rules that the web app depends on:
 * - every input is refused when it has a field the host's struct does not declare (`deny_unknown_fields`) or misses one;
 * - a call over the 8 KiB action limit is refused, so a create sent in 4 KiB chunks with its wrap fails as on a host;
 * - a vault id (and a list cursor) must be one the host can make, `vault_` and 32 lowercase hex (`VaultId::parse`);
 * - chunks go in order from 0 under one request id, each chunk's text canonical base64url, each carrying the link of the
 *   next (`ChainCheck` in write_proof.rs): chunk 0 carries the proof and the digest it signs (and a create's key), and the
 *   proof is checked before anything is staged; each later chunk must hash to the link the one before carried; the final
 *   chunk's link must be the terminator for the file length, the chunk count and the wrap (a create's, on its final chunk
 *   only); then the commit checks the generation, the vault id and the request id inside the file, that
 *   `ciphertext_sha256` is the SHA-256 of the canonically decoded ciphertext (`validate_envelope_structure`) and the one
 *   signed;
 * - a list names a write key by its short form (`write_key_sha256`), a head by the full key;
 * - the same final file sent again once it is stored is an idempotent retry: a receipt for the stored generation with
 *   `idempotent_retry` true, checked before the stale rule (`commit_envelope`); a create sent again counts only with the
 *   same key, wrap and file and a valid create proof (`check_write_key`);
 * - a deleted vault (its id in a host's `deleted`, the tombstone) is never listed, and its head, chunks and writes are
 *   refused, as `refuse_deleted` does;
 * - every refusal is the same generic error, as the contract says;
 * - a create through `owner_put_chunk` is refused, as on a host since signed creates (#830 S2, D434): a host takes a new
 *   vault only after `secrets.vault.owner_create` admitted the account's signed statement, and refuses a key on any chunk.
 *   The tab cannot sign that statement yet (S3, S4), so the double has no `owner_create`; a test that needs a vault made by
 *   the tab's create path asks for {@link DoubleOptions.unsignedCreates}, which no real host offers.
 *
 * Proofs are checked two ways. With `composite` (the real vault module) the double verifies the Ed25519 half of the
 * composite signature (RFC 10073, D434) over the contract's message with the Ed25519 half of the vault's key; Node has no
 * ML-DSA, so the ML-DSA half is left to the Rust tests and the host. With `fake` (the JS stand-in module) it expects the
 * stand-in's proof, a digest of key and message padded to a real proof's length. Either way a proof over another message
 * is refused, and every key, proof and link has its real length, so the 8 KiB limit is exercised as on a host.
 */
import { createHash, createPublicKey, verify } from "node:crypto";
import type { UploadPlan } from "../src/shell/sections/secrets-module";

/** The relay call the web app makes. */
export type RelayCall = (actionId: string, input: Record<string, unknown>) => Promise<Record<string, unknown>>;

/** One stored vault on a double host: its file, its write key (unpadded base64url) and its wrap. */
export interface DoubleVault { envelope: string; writePublicKey: string; wrap: string }

/** A vault id the host can make (`VaultId::parse`). */
const VAULT_ID = /^vault_[0-9a-f]{32}$/;

/** `text` decoded as canonical unpadded base64url, or undefined when it is not (`decode_canonical_b64`). */
function canonical(text: unknown): Buffer | undefined {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text)) return undefined;
  const bytes = Buffer.from(text, "base64url");
  return bytes.toString("base64url") === text ? bytes : undefined;
}

/** The 8 KiB action limit (`MAX_ACTION_BYTES`). */
const MAX_ACTION_BYTES = 8192;
/** Room the host keeps for a list reply's framing (`OWNER_LIST_PAGE_BYTES`). */
const OWNER_LIST_PAGE_BYTES = MAX_ACTION_BYTES - 256;

/** The fields each input must carry, and those it may. */
const SHAPES: Record<string, { required: string[]; optional: string[] }> = {
  "secrets.role.status": { required: [], optional: [] },
  "secrets.vault.owner_list": { required: [], optional: ["after"] },
  "secrets.vault.owner_head": { required: ["vault_id"], optional: [] },
  "secrets.vault.owner_get_chunk": { required: ["vault_id", "offset", "max_bytes"], optional: [] },
  "secrets.vault.owner_put_chunk": { required: ["vault_id", "expected_generation", "request_id", "total_bytes", "offset", "data_b64", "next_link"], optional: ["write_proof", "ciphertext_sha256", "write_public_key", "wrap"] },
};

/** Raw bytes of a composite write key, a composite proof and a link (write_proof.rs). */
const KEY_BYTES = 1984, PROOF_BYTES = 3373, LINK_BYTES = 32;
/** Where the Ed25519 halves start in a key and in a proof. */
const KEY_ED25519_AT = 1952, PROOF_ED25519_AT = 3309;
/** RFC 10073's fixed prefix of the composite message representative. */
const COMPOSITE_PREFIX = Buffer.from("CompositeAlgorithmSignatures2025");
/** RFC 10073's label of ML-DSA-65 + Ed25519 with SHA-512. */
const COMPOSITE_LABEL = Buffer.from("COMPSIG-MLDSA65-Ed25519-SHA512");
/** The context of a write proof (contracts/u5-roles.md §7). */
const WRITE_CONTEXT = Buffer.from("infraternal/secrets/write/v2");

/** A big-endian unsigned integer of `size` bytes. */
function be(value: number, size: number): Buffer {
  const out = Buffer.alloc(8);
  out.writeBigUInt64BE(BigInt(value));
  return out.subarray(8 - size);
}

/** Link `h(i)` of a chunk (contracts/secrets.md §4a). */
export const chainLink = (index: number, offset: number, chunk: Uint8Array, next: Uint8Array): Buffer => createHash("sha256")
  .update("infraternal secrets write link v1\0").update(be(index, 4)).update(be(offset, 8)).update(be(chunk.byteLength, 4)).update(chunk).update(next).digest();

/** The terminator: file length, chunk count, and on a create the wrap's SHA-256. */
export function chainEnd(total: number, count: number, wrap: string | null): Buffer {
  const hash = createHash("sha256").update("infraternal secrets write end v1\0").update(be(total, 8)).update(be(count, 4));
  if (wrap === null) hash.update(Buffer.from([0]));
  else hash.update(Buffer.from([1])).update(createHash("sha256").update(wrap).digest());
  return hash.digest();
}

/** The message a write proof signs (contracts/secrets.md §4a): binary, the vault as its 16 raw bytes. */
export function writeMessage(vaultId: string, expected: number, requestId: string, total: number, digestHex: string, head: Uint8Array): Buffer {
  return Buffer.concat([
    Buffer.from(vaultId.slice("vault_".length), "hex"), be(expected, 8), be(expected + 1, 8), Buffer.from([requestId.length]),
    Buffer.from(requestId, "ascii"), be(total, 8), Buffer.from(digestHex, "hex"), head,
  ]);
}

/** A stand-in write key for `tag`: 1,984 bytes, unpadded base64url, the length of a real one. */
export function fakeWriteKey(tag: string): string {
  const seed = createHash("sha256").update(tag).digest();
  return Buffer.concat(Array.from({ length: KEY_BYTES / 32 }, () => seed)).subarray(0, KEY_BYTES).toString("base64url");
}

/** A key's short form: lowercase hex SHA-256 of its raw bytes (U5 contract §6). */
export const keyShortForm = (key: string): string => createHash("sha256").update(Buffer.from(key, "base64url")).digest("hex");

/** The stand-in module's proof of `message` with `key`: a digest of both, padded to a real proof's 3,373 bytes. */
export function fakeProof(key: string, message: Uint8Array): string {
  const proof = Buffer.alloc(PROOF_BYTES);
  createHash("sha256").update(key).update(message).digest().copy(proof);
  return proof.toString("base64url");
}

/**
 * Signs the upload of `envelope` as the vault module does (`vaultSignUpload`), with `prove` making the proof: the chain built
 * backwards, the message over its head, and the plan. A create passes `wrap`; a later write passes null.
 */
export function signUpload(key: string, prove: (message: Buffer) => string, vaultId: string, expected: number, envelope: string, wrap: string | null, first: number, rest: number): UploadPlan {
  const file = Buffer.from(envelope);
  const places: [number, number][] = [];
  for (let offset = 0; offset < file.byteLength;) {
    const len = Math.min(offset === 0 ? first : rest, file.byteLength - offset);
    places.push([offset, len]);
    offset += len;
  }
  let next = chainEnd(file.byteLength, places.length, wrap);
  const chunks: { offset: number; len: number; next_link: string }[] = [];
  for (let index = places.length - 1; index >= 0; index -= 1) {
    const [offset, len] = places[index]!;
    chunks.unshift({ offset, len, next_link: next.toString("base64url") });
    next = chainLink(index, offset, file.subarray(offset, offset + len), next);
  }
  const sealed = JSON.parse(envelope) as { request_id: string; ciphertext_sha256: string };
  const message = writeMessage(vaultId, expected, sealed.request_id, file.byteLength, sealed.ciphertext_sha256, next);
  return {
    expected_generation: expected, request_id: sealed.request_id, total_bytes: file.byteLength, write_proof: prove(message),
    write_public_key: expected === 0 ? key : null, write_key_sha256: keyShortForm(key),
    write_digest: createHash("sha256").update(message).digest("hex"), chunks,
  };
}

/** {@link signUpload} with the stand-in's proof. */
export const fakeSignUpload = (key: string, vaultId: string, expected: number, envelope: string, wrap: string | null, first: number, rest: number): UploadPlan =>
  signUpload(key, (message) => fakeProof(key, message), vaultId, expected, envelope, wrap, first, rest);

/** Verifies `proof` of `message` under `key`, the real way (the Ed25519 half) or the stand-in's way. */
function proved(kind: "composite" | "fake", key: string, message: Uint8Array, proof: string): boolean {
  const keyBytes = canonical(key), proofBytes = canonical(proof);
  if (keyBytes?.byteLength !== KEY_BYTES || proofBytes?.byteLength !== PROOF_BYTES) return false;
  if (kind === "fake") return proof === fakeProof(key, message);
  try {
    const representative = Buffer.concat([
      COMPOSITE_PREFIX, COMPOSITE_LABEL, Buffer.from([WRITE_CONTEXT.length]), WRITE_CONTEXT, createHash("sha512").update(message).digest(),
    ]);
    const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: keyBytes.subarray(KEY_ED25519_AT).toString("base64url") }, format: "jwk" });
    return verify(null, representative, publicKey, proofBytes.subarray(PROOF_ED25519_AT));
  } catch { return false; }
}

/** The double, and what a test reads or changes in it. */
export interface HostsDouble {
  /** The relay call to hand the web app's transport. */
  readonly call: RelayCall;
  /** Every call as made, in order. */
  readonly calls: { action: string; host: string; input: Record<string, unknown> }[];
  /** The vaults each host keeps. */
  readonly hosts: Map<string, { storing: boolean; answers: boolean; vaults: Map<string, DoubleVault>; deleted: Set<string> }>;
  /** Runs before each call is answered: a test can change the store between two chunks, or hold a call. */
  before?: (action: string, host: string, input: Record<string, unknown>) => void | Promise<void>;
  /** Runs once a call is answered, before the reply goes back: a test can lock the page in the gap after a commit. */
  after?: (action: string, host: string, reply: Record<string, unknown>) => void | Promise<void>;
}

/** How a double behaves; every field is optional and the defaults are a host's. */
export interface DoubleOptions {
  /** Hosts that answer but keep no vaults (the role is off). */
  notStoring?: readonly string[];
  /** Hosts that never answer. */
  silent?: readonly string[];
  /** How proofs are checked: the stand-in module's digests (the default) or the Ed25519 half of real composite proofs. */
  proofs?: "composite" | "fake";
  /**
   * Takes a create sent the way the tab sends it today: the write key on a small chunk 0 and no signed statement before it.
   * No real host does since #830 S2. It exists so the tab's read, save and lock paths can be tested on vaults its create
   * path made, until the tab signs creates (S3, S4); a test that sets it says so, and the default double refuses.
   */
  unsignedCreates?: boolean;
}

/**
 * Double hosts named `names`. Each stores vaults unless listed in `notStoring`; one in `silent` never answers.
 */
export function createHostsDouble(names: readonly string[], options: DoubleOptions = {}): HostsDouble {
  const proofs = options.proofs ?? "fake";
  const hosts = new Map(names.map((name) => [name, { storing: !options.notStoring?.includes(name), answers: !options.silent?.includes(name), vaults: new Map<string, DoubleVault>(), deleted: new Set<string>() }]));
  /** An upload in progress: what chunk 0 proved, and the link the next chunk must hash to. */
  const staged = new Map<string, { requestId: string; total: number; parts: Buffer[]; index: number; expected: Buffer; digest: string; key: string; create: boolean }>();
  const refuse = (): never => { throw new Error("refused"); };
  const double: HostsDouble = {
    calls: [],
    hosts,
    async call(action, routed) {
      const reply = await answer(action, routed);
      await double.after?.(action, routed.host_id as string, reply);
      return reply;
    },
  };
  /** One call's answer, by the host's rules; see {@link HostsDouble.call}. */
  async function answer(action: string, routed: Record<string, unknown>): Promise<Record<string, unknown>> {
      // The relay shape: exactly the host and the contract's input, nothing else.
      const keys = Object.keys(routed).sort();
      if (keys.join(",") !== "host_id,input" || typeof routed.host_id !== "string") refuse();
      const hostId = routed.host_id as string;
      const input = routed.input as Record<string, unknown>;
      double.calls.push({ action, host: hostId, input });
      await double.before?.(action, hostId, input);
      const host = hosts.get(hostId);
      if (!host || !host.answers) throw new Error("the host is not connected");
      const shape = SHAPES[action];
      if (!shape || !input || typeof input !== "object") return refuse();
      for (const field of Object.keys(input)) if (!shape.required.includes(field) && !shape.optional.includes(field)) refuse();
      for (const field of shape.required) if (!(field in input)) refuse();
      if (Buffer.byteLength(JSON.stringify(input)) > MAX_ACTION_BYTES) refuse();
      if (action === "secrets.role.status") return { node_id: "local", role_enabled: host.storing, vault_count: host.vaults.size };
      if (!host.storing) refuse();
      const generationOf = (vault: DoubleVault): number => Number(JSON.parse(vault.envelope).generation);
      if (action === "secrets.vault.owner_list") {
        const after = input.after as string | undefined;
        if (after !== undefined && (typeof after !== "string" || !VAULT_ID.test(after))) refuse();
        const ids = [...host.vaults.keys()].filter((id) => !host.deleted.has(id) && (!after || id > after)).sort();
        const vaults: Record<string, unknown>[] = [];
        let used = 0;
        let next: string | null = null;
        for (const id of ids) {
          const vault = host.vaults.get(id)!;
          const entry = { vault_id: id, generation: generationOf(vault), size: Buffer.byteLength(vault.envelope), write_key_sha256: keyShortForm(vault.writePublicKey), wrap: vault.wrap };
          const cost = Buffer.byteLength(JSON.stringify(entry)) + 1;
          if (used + cost > OWNER_LIST_PAGE_BYTES) { next = (vaults.at(-1)?.vault_id as string | undefined) ?? null; break; }
          used += cost;
          vaults.push(entry);
        }
        return { vaults, next };
      }
      const vaultId = input.vault_id as string;
      if (typeof vaultId !== "string" || !VAULT_ID.test(vaultId) || host.deleted.has(vaultId)) refuse();
      const vault = host.vaults.get(vaultId);
      if (action === "secrets.vault.owner_head") {
        if (!vault) return { vault_id: vaultId, generation: 0, ciphertext_sha256: null, write_public_key: null, wrap: null };
        return { vault_id: vaultId, generation: generationOf(vault), ciphertext_sha256: JSON.parse(vault.envelope).ciphertext_sha256 ?? null, write_public_key: vault.writePublicKey, wrap: vault.wrap };
      }
      if (action === "secrets.vault.owner_get_chunk") {
        const offset = input.offset as number, max = input.max_bytes as number;
        if (!vault || !Number.isSafeInteger(offset) || !Number.isSafeInteger(max) || max < 1 || max > 4096) return refuse();
        const bytes = Buffer.from(vault.envelope);
        if (offset >= bytes.byteLength) refuse();
        const slice = bytes.subarray(offset, offset + max);
        return { vault_id: vaultId, generation: generationOf(vault), total_bytes: bytes.byteLength, offset, data_b64: slice.toString("base64url"), done: offset + slice.byteLength === bytes.byteLength };
      }
      // owner_put_chunk
      const expected = input.expected_generation as number, offset = input.offset as number, total = input.total_bytes as number;
      const requestId = input.request_id as string;
      const key = `${hostId}/${vaultId}`;
      const data = canonical(input.data_b64);
      const nextLink = canonical(input.next_link);
      if (!data || !data.byteLength || data.byteLength > 4096 || nextLink?.byteLength !== LINK_BYTES) return refuse();
      if (offset === 0) {
        // Chunk 0: the proof is checked before anything is staged. A create carries the key; any other write uses the stored one.
        staged.delete(key);
        const proof = input.write_proof, digest = input.ciphertext_sha256, sent = input.write_public_key;
        if (typeof proof !== "string" || typeof digest !== "string" || !/^[0-9a-f]{64}$/.test(digest) || !Number.isSafeInteger(total) || data.byteLength > total) return refuse();
        const create = expected === 0;
        // A host refuses a key on any chunk and a create it never admitted (#830 S2); only the seeding option takes them.
        if ((create || sent !== undefined) && !options.unsignedCreates) refuse();
        if (create !== (sent !== undefined)) refuse();
        // A create of a stored vault counts only as the same create sent again: the same key (`check_write_key`).
        if (sent !== undefined && vault && sent !== vault.writePublicKey) refuse();
        const writeKey = (sent as string | undefined) ?? vault?.writePublicKey;
        if (typeof writeKey !== "string") return refuse();
        const head = chainLink(0, 0, data, nextLink);
        if (!proved(proofs, writeKey, writeMessage(vaultId, expected, requestId, total, digest, head), proof)) refuse();
        staged.set(key, { requestId, total, parts: [data], index: 1, expected: nextLink, digest, key: writeKey, create });
      } else {
        const stage = staged.get(key);
        const received = stage ? stage.parts.reduce((sum, part) => sum + part.byteLength, 0) : -1;
        if (!stage || stage.requestId !== requestId || stage.total !== total || received !== offset) return refuse();
        if (input.write_proof !== undefined || input.ciphertext_sha256 !== undefined || input.write_public_key !== undefined) { staged.delete(key); refuse(); }
        if (!chainLink(stage.index, offset, data, nextLink).equals(stage.expected)) { staged.delete(key); refuse(); }
        stage.parts.push(data);
        stage.index += 1;
        stage.expected = nextLink;
      }
      const stage = staged.get(key)!;
      const now = stage.parts.reduce((sum, part) => sum + part.byteLength, 0);
      if (now > total) { staged.delete(key); refuse(); }
      // Only a create's final chunk carries the wrap.
      if (input.wrap !== undefined && (!stage.create || now !== total)) { staged.delete(key); refuse(); }
      if (now < total) return { vault_id: vaultId, received_bytes: now, committed: false };
      staged.delete(key);
      const wrap = stage.create ? input.wrap : null;
      if (stage.create && (typeof wrap !== "string" || Buffer.byteLength(wrap) > 2048)) return refuse();
      if (!chainEnd(total, stage.index, wrap as string | null).equals(stage.expected)) refuse();
      const text = Buffer.concat(stage.parts).toString("utf8");
      const envelope = JSON.parse(text) as Record<string, unknown>;
      if (envelope.vault_id !== vaultId || envelope.request_id !== requestId || envelope.generation !== expected + 1) refuse();
      const ciphertext = canonical(envelope.ciphertext);
      if (!ciphertext || createHash("sha256").update(ciphertext).digest("hex") !== envelope.ciphertext_sha256 || envelope.ciphertext_sha256 !== stage.digest) refuse();
      const receipt = (generation: number, retry: boolean) => ({ vault_id: vaultId, received_bytes: now, committed: true, receipt: { vault_id: vaultId, generation, ciphertext_sha256: String(envelope.ciphertext_sha256), idempotent_retry: retry, durable: true } });
      if (!vault) {
        if (!stage.create) return refuse();
        host.vaults.set(vaultId, { envelope: text, writePublicKey: stage.key, wrap: wrap as string });
      } else if (stage.create) {
        // The same create sent again after a lost reply (`check_write_key`): the key, the wrap and the file already stored.
        // It changes nothing. Anything else carrying a key is refused.
        if (wrap !== vault.wrap || !Bun.deepEquals(JSON.parse(vault.envelope), envelope, true)) refuse();
        return receipt(generationOf(vault), true);
      } else {
        // The very file already stored: a retry whose first answer was lost. Before the stale rule, as the host orders it.
        if (Bun.deepEquals(JSON.parse(vault.envelope), envelope, true)) return receipt(generationOf(vault), true);
        if (generationOf(vault) !== expected) refuse();
        host.vaults.set(vaultId, { ...vault, envelope: text });
      }
      return receipt(expected + 1, false);
  }
  return double;
}
