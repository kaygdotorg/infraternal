// SPDX-License-Identifier: AGPL-3.0-only
/**
 * A test double of the hosts that store vaults, answering the owner actions with exactly the contract's shapes
 * (contracts/secrets.md §4a and §8, `crates/plugins/secrets/src/owner.rs`), behind a relay call of `{host_id, input}`.
 *
 * It keeps the host's rules that the web app depends on:
 * - every input is refused when it has a field the host's struct does not declare (`deny_unknown_fields`) or misses one;
 * - a call over the 8 KiB action limit is refused, so a create sent in 4 KiB chunks with its wrap fails as on a host;
 * - a vault id (and a list cursor) must be one the host can make, `vault_` and 32 lowercase hex (`VaultId::parse`);
 * - chunks go in order from 0 under one request id, each chunk's text canonical base64url; the final chunk commits,
 *   checking the generation, the vault id and the request id inside the file, that `ciphertext_sha256` is the SHA-256 of
 *   the canonically decoded ciphertext (`validate_envelope_structure`), the write key rules and the write proof (a
 *   create's proof covers the wrap's SHA-256);
 * - the same final file sent again once it is stored is an idempotent retry: a receipt for the stored generation with
 *   `idempotent_retry` true, checked before the stale rule (`commit_envelope`); a create sent again counts only with the
 *   same key, wrap and file and a valid create proof (`check_write_key`);
 * - a deleted vault (its id in a host's `deleted`, the tombstone) is never listed, and its head, chunks and writes are
 *   refused, as `refuse_deleted` does;
 * - every refusal is the same generic error, as the contract says.
 *
 * Proofs are checked two ways. With `ed25519` (the real vault module) the double verifies the Ed25519 signature over the
 * contract's message with the vault's public key. With `fake` (the JS stand-in module) it expects the stand-in's spelled-out
 * proof text, built from the same message. Either way a proof over another message is refused.
 */
import { createHash, createPublicKey, verify } from "node:crypto";

/** The relay call the web app makes. */
export type RelayCall = (actionId: string, input: Record<string, unknown>) => Promise<Record<string, unknown>>;

/** One stored vault on a double host. */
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
  "secrets.vault.owner_put_chunk": { required: ["vault_id", "expected_generation", "request_id", "total_bytes", "offset", "data_b64", "write_proof"], optional: ["write_public_key", "wrap"] },
};

/** The message a write proof signs (contracts/secrets.md §4a). */
export function writeMessage(vaultId: string, expected: number, envelope: Record<string, unknown>): string {
  return `infraternal/secrets/write/v1|${vaultId}|${expected}|${String(envelope.generation)}|${String(envelope.account_key_binding)}|${String(envelope.nonce)}|${String(envelope.ciphertext_sha256)}|${String(envelope.request_id)}`;
}

/** The message a create proof signs: the write message at generation 0, then the wrap's lowercase hex SHA-256. */
export const createMessage = (vaultId: string, envelope: Record<string, unknown>, wrap: string): string =>
  `${writeMessage(vaultId, 0, envelope)}|${createHash("sha256").update(wrap).digest("hex")}`;

/** The stand-in module's proof of `message` with `key`: plain text, so a test can see what was proved. */
export const fakeProof = (key: string, message: string): string => `fake-proof:${key}:${createHash("sha256").update(message).digest("hex")}`;

/** Verifies `proof` of `message` under `key`, the real way or the stand-in's way. */
function proved(kind: "ed25519" | "fake", key: string, message: string, proof: string): boolean {
  if (kind === "fake") return proof === fakeProof(key, message);
  try {
    const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: key }, format: "jwk" });
    return verify(null, Buffer.from(message), publicKey, Buffer.from(proof, "base64url"));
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

/**
 * Double hosts named `names`. Each stores vaults unless listed in `notStoring`; one in `silent` never answers.
 */
export function createHostsDouble(names: readonly string[], options: { notStoring?: readonly string[]; silent?: readonly string[]; proofs?: "ed25519" | "fake" } = {}): HostsDouble {
  const proofs = options.proofs ?? "fake";
  const hosts = new Map(names.map((name) => [name, { storing: !options.notStoring?.includes(name), answers: !options.silent?.includes(name), vaults: new Map<string, DoubleVault>(), deleted: new Set<string>() }]));
  const staged = new Map<string, { requestId: string; total: number; parts: Buffer[] }>();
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
          const entry = { vault_id: id, generation: generationOf(vault), size: Buffer.byteLength(vault.envelope), write_public_key: vault.writePublicKey, wrap: vault.wrap };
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
      if (!data || data.byteLength > 4096) return refuse();
      let stage = staged.get(key);
      if (offset === 0) { stage = { requestId, total, parts: [] }; staged.set(key, stage); }
      const received = stage ? stage.parts.reduce((sum, part) => sum + part.byteLength, 0) : -1;
      if (!stage || stage.requestId !== requestId || stage.total !== total || received !== offset) refuse();
      stage!.parts.push(data);
      const now = received + data.byteLength;
      if (now > total) { staged.delete(key); refuse(); }
      if (now < total) return { vault_id: vaultId, received_bytes: now, committed: false };
      staged.delete(key);
      const text = Buffer.concat(stage!.parts).toString("utf8");
      const envelope = JSON.parse(text) as Record<string, unknown>;
      if (envelope.vault_id !== vaultId || envelope.request_id !== requestId || envelope.generation !== expected + 1) refuse();
      const ciphertext = canonical(envelope.ciphertext);
      if (!ciphertext || createHash("sha256").update(ciphertext).digest("hex") !== envelope.ciphertext_sha256) refuse();
      const proof = input.write_proof as string;
      const receipt = (generation: number, retry: boolean) => ({ vault_id: vaultId, received_bytes: now, committed: true, receipt: { vault_id: vaultId, generation, ciphertext_sha256: String(envelope.ciphertext_sha256), idempotent_retry: retry, durable: true } });
      if (!vault) {
        const publicKey = input.write_public_key, wrap = input.wrap;
        if (expected !== 0 || typeof publicKey !== "string" || typeof wrap !== "string" || Buffer.byteLength(wrap) > 2048) return refuse();
        if (!proved(proofs, publicKey, createMessage(vaultId, envelope, wrap), proof)) refuse();
        host.vaults.set(vaultId, { envelope: text, writePublicKey: publicKey, wrap });
      } else if (input.write_public_key !== undefined || input.wrap !== undefined) {
        // The same create sent again after a lost reply (`check_write_key`): the key, the wrap and the file already stored,
        // and a create proof for them. It changes nothing. Anything else carrying a key is refused.
        const same = expected === 0 && input.write_public_key === vault.writePublicKey && input.wrap === vault.wrap && Bun.deepEquals(JSON.parse(vault.envelope), envelope, true);
        if (!same || !proved(proofs, vault.writePublicKey, createMessage(vaultId, envelope, vault.wrap), proof)) refuse();
        return receipt(generationOf(vault), true);
      } else {
        if (!proved(proofs, vault.writePublicKey, writeMessage(vaultId, expected, envelope), proof)) refuse();
        // The very file already stored: a retry whose first answer was lost. Before the stale rule, as the host orders it.
        if (Bun.deepEquals(JSON.parse(vault.envelope), envelope, true)) return receipt(generationOf(vault), true);
        if (generationOf(vault) !== expected) refuse();
        host.vaults.set(vaultId, { ...vault, envelope: text });
      }
      return receipt(expected + 1, false);
  }
  return double;
}
