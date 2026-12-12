// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The owner actions a Secrets host answers (#830, contracts/secrets.md §4a and §8): their ids and their inputs and replies,
 * field for field as `crates/plugins/secrets/src/owner.rs` and `plugin.rs` declare them.
 *
 * The host's structs refuse unknown fields (`deny_unknown_fields`), so an input here must carry exactly these fields and no
 * more. The relay that carries a call from the server to the host names the host apart from the input (see
 * `secrets-transport.ts`); nothing of the routing goes inside these shapes.
 *
 * The field lists are also written out as arrays ({@link OWNER_FIELDS}), checked against the types by the compiler in both
 * directions, so `secrets-owner-actions.test.ts` can compare them with the contract's own text.
 */

/** `secrets.vault.owner_list`: one page of the vaults this host keeps. */
export const VAULT_OWNER_LIST_ACTION = "secrets.vault.owner_list";
/** `secrets.vault.owner_head`: one vault's generation, digest, write key and wrap. */
export const VAULT_OWNER_HEAD_ACTION = "secrets.vault.owner_head";
/** `secrets.vault.owner_get_chunk`: one bounded piece of a vault's stored file. */
export const VAULT_OWNER_GET_CHUNK_ACTION = "secrets.vault.owner_get_chunk";
/** `secrets.vault.owner_put_chunk`: one bounded piece of a proved write. */
export const VAULT_OWNER_PUT_CHUNK_ACTION = "secrets.vault.owner_put_chunk";
/** `secrets.role.status`: whether the host stores vaults at all. */
export const ROLE_STATUS_ACTION = "secrets.role.status";

/** Most raw bytes one chunk may carry (`MAX_VAULT_CHUNK_BYTES` in plugin.rs), so a call fits the 8 KiB action limit. */
export const MAX_VAULT_CHUNK_BYTES = 4096;
/** Most bytes of a vault's ciphertext (`MAX_VAULT_CIPHERTEXT_BYTES` in envelope.rs). */
export const MAX_VAULT_CIPHERTEXT_BYTES = 16 * 1024 * 1024;
/** Most bytes of a stored file, its JSON included (`MAX_SERIALIZED_ENVELOPE_BYTES` in plugin.rs). */
export const MAX_SERIALIZED_ENVELOPE_BYTES = Math.floor((MAX_VAULT_CIPHERTEXT_BYTES * 4) / 3) + 4096;
/** Most bytes of a vault key wrap the host keeps (`MAX_WRAP_BYTES` in store.rs). */
export const MAX_WRAP_BYTES = 2048;
/**
 * Most raw bytes per chunk of a create: its final chunk also carries the wrap (up to {@link MAX_WRAP_BYTES}), and a 4 KiB
 * chunk beside a 2 KiB wrap would not fit 8 KiB once base64url-encoded (contracts/secrets.md §4a, "Request size").
 */
export const CREATE_CHUNK_BYTES = 2048;
/**
 * Most raw bytes in chunk 0 of a create, which also carries the composite proof (4,498 characters), the write key (2,646),
 * the ciphertext digest and a link: about 7.3 KiB with its framing, so little room is left (D434, §4a "Request size").
 */
export const CREATE_FIRST_CHUNK_BYTES = 256;
/** Most raw bytes in chunk 0 of a later write, which carries the proof, the digest and a link but no key. */
export const WRITE_FIRST_CHUNK_BYTES = 2048;
/** Length of a write key in unpadded base64url: the 1,984-byte composite ML-DSA-65 + Ed25519 key (D434). */
export const WRITE_KEY_TEXT = 2646;
/** Length of a write proof in unpadded base64url: a 3,373-byte composite signature. */
export const WRITE_PROOF_TEXT = 4498;
/** Length of a chain link in unpadded base64url: 32 bytes. */
export const LINK_TEXT = 43;

/** Input of `owner_list` (`OwnerListRequest`): the previous page's `next`, or nothing for the first page. */
export interface OwnerListRequest {
  after?: string;
}

/** One vault of `owner_list` (`OwnerVaultEntry`). */
export interface OwnerVaultEntry {
  /** Opaque vault id, `vault_<32 lowercase hex>`. */
  vault_id: string;
  /** Committed generation. */
  generation: number;
  /** Stored file size in bytes. */
  size: number;
  /**
   * The short form of the vault's write key (lowercase hex SHA-256 of its raw bytes), or null when it has none. A list names
   * the hash because a full composite key would leave room for two vaults per page.
   */
  write_key_sha256: string | null;
  /** The vault's key wrap as JSON text (ciphertext under the account key), or null when its create stored none. */
  wrap: string | null;
}

/** Reply of `owner_list` (`OwnerVaultList`): one page, in vault id order. */
export interface OwnerVaultList {
  vaults: OwnerVaultEntry[];
  /** Pass as `after` for the next page; null on the last page. */
  next: string | null;
}

/** Input of `owner_head` (`OwnerVaultRequest`). */
export interface OwnerVaultRequest {
  vault_id: string;
}

/** Reply of `owner_head` (`OwnerVaultHead`). Generation 0 and nulls mean the vault does not exist. */
export interface OwnerVaultHead {
  vault_id: string;
  generation: number;
  /** Lowercase hex SHA-256 of the stored ciphertext, when the vault exists. */
  ciphertext_sha256: string | null;
  write_public_key: string | null;
  wrap: string | null;
}

/** Input of `owner_get_chunk` (`OwnerGetChunkRequest`). */
export interface OwnerGetChunkRequest {
  vault_id: string;
  /** Byte offset into the stored file. */
  offset: number;
  /** Most raw bytes wanted, `1..=MAX_VAULT_CHUNK_BYTES`. */
  max_bytes: number;
}

/** Reply of `owner_get_chunk`, the same as `get_chunk`'s (`GetChunkResponse`). */
export interface GetChunkResponse {
  vault_id: string;
  /** Committed generation of the file being read. */
  generation: number;
  /** Total stored file length in bytes. */
  total_bytes: number;
  /** Where `data_b64` starts. */
  offset: number;
  /** Canonical unpadded base64url of the raw chunk bytes. */
  data_b64: string;
  /** True when `offset + chunk length == total_bytes`. */
  done: boolean;
}

/** Input of `owner_put_chunk` (`OwnerPutChunkRequest`). */
export interface OwnerPutChunkRequest {
  vault_id: string;
  /** The generation being replaced, 0 for a create. */
  expected_generation: number;
  /** The request id inside the file being written. */
  request_id: string;
  /** Exact total file length in bytes. */
  total_bytes: number;
  /** Where this chunk starts; chunks go in order from 0. */
  offset: number;
  /** Canonical unpadded base64url of the raw chunk bytes. */
  data_b64: string;
  /** The link of the next chunk, or the chain's terminator on the last one (unpadded base64url, 32 bytes). */
  next_link: string;
  /** The composite write proof (unpadded base64url, 3,373 bytes); on chunk 0 only. */
  write_proof?: string;
  /** The ciphertext digest the proof signs (64 lowercase hex); on chunk 0 only. */
  ciphertext_sha256?: string;
  /** The public write key (unpadded base64url, 1,984 bytes); on chunk 0 of a create only. */
  write_public_key?: string;
  /** The vault key wrap (JSON text); on the final chunk of a create only. */
  wrap?: string;
}

/** The receipt of a committed write (`WriteReceipt`). */
export interface WriteReceipt {
  vault_id: string;
  generation: number;
  ciphertext_sha256: string;
  idempotent_retry: boolean;
  durable: boolean;
}

/** Reply of `owner_put_chunk`, the same as `put_chunk`'s (`PutChunkResponse`). */
export interface PutChunkResponse {
  vault_id: string;
  /** Bytes staged so far for this write. */
  received_bytes: number;
  /** True once the final chunk passed every check and the file is in place. */
  committed: boolean;
  /** Present when `committed`. */
  receipt?: WriteReceipt;
}

/** Reply of `secrets.role.status` (`RoleStatusOutput`). It carries no vault ids. */
export interface RoleStatusReply {
  node_id: string;
  role_enabled: boolean;
  vault_count: number;
}

/** Exactly the keys of `T`, each once: a list that misses or invents a field does not compile. */
type FieldList<T> = readonly (keyof T)[] & { readonly length: number };
/** Checks at compile time that `fields` names every key of `T` and nothing else. */
const fieldsOf = <T>() => <const L extends readonly (keyof T)[]>(fields: L & ([keyof T] extends [L[number]] ? unknown : never)): FieldList<T> => fields;

/** Every shape's fields in the contract's order, for the test that compares them with contracts/secrets.md. */
export const OWNER_FIELDS = {
  OwnerListRequest: fieldsOf<OwnerListRequest>()(["after"]),
  OwnerVaultEntry: fieldsOf<OwnerVaultEntry>()(["vault_id", "generation", "size", "write_key_sha256", "wrap"]),
  OwnerVaultList: fieldsOf<OwnerVaultList>()(["vaults", "next"]),
  OwnerVaultRequest: fieldsOf<OwnerVaultRequest>()(["vault_id"]),
  OwnerVaultHead: fieldsOf<OwnerVaultHead>()(["vault_id", "generation", "ciphertext_sha256", "write_public_key", "wrap"]),
  OwnerGetChunkRequest: fieldsOf<OwnerGetChunkRequest>()(["vault_id", "offset", "max_bytes"]),
  GetChunkResponse: fieldsOf<GetChunkResponse>()(["vault_id", "generation", "total_bytes", "offset", "data_b64", "done"]),
  OwnerPutChunkRequest: fieldsOf<OwnerPutChunkRequest>()(["vault_id", "expected_generation", "request_id", "total_bytes", "offset", "data_b64", "next_link", "write_proof", "ciphertext_sha256", "write_public_key", "wrap"]),
  WriteReceipt: fieldsOf<WriteReceipt>()(["vault_id", "generation", "ciphertext_sha256", "idempotent_retry", "durable"]),
  PutChunkResponse: fieldsOf<PutChunkResponse>()(["vault_id", "received_bytes", "committed", "receipt"]),
  RoleStatusReply: fieldsOf<RoleStatusReply>()(["node_id", "role_enabled", "vault_count"]),
} as const;
