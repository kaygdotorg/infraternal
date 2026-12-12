// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Pins the web app's owner action shapes (`secrets-owner-actions.ts`) to the host's own words: the contract text
 * (contracts/secrets.md §4a and §8) for the owner calls, and the Rust structs in this tree for the `get_chunk` and `put_chunk`
 * shapes the owner calls reuse. A field renamed on either side makes this fail.
 */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  CREATE_CHUNK_BYTES, CREATE_FIRST_CHUNK_BYTES, MAX_VAULT_CHUNK_BYTES, WRITE_FIRST_CHUNK_BYTES, MAX_WRAP_BYTES, OWNER_FIELDS, ROLE_STATUS_ACTION, VAULT_OWNER_GET_CHUNK_ACTION,
  VAULT_OWNER_HEAD_ACTION, VAULT_OWNER_LIST_ACTION, VAULT_OWNER_PUT_CHUNK_ACTION,
} from "./secrets-owner-actions";

/** The repository root, from this file's place in it. */
const ROOT = join(import.meta.dir, "../../../../..");
/** The text of contracts/secrets.md, which the shapes are pinned against. */
const contract = readFileSync(join(ROOT, "contracts/secrets.md"), "utf8");
/** The names inside the first `{…}` after `marker` in the contract, nested braces flattened in order. */
function braceFields(marker: string, nth = 0): string[] {
  const at = contract.indexOf(marker);
  expect(at, `contract mentions ${marker}`).toBeGreaterThanOrEqual(0);
  let start = at;
  for (let index = 0; index <= nth; index += 1) start = contract.indexOf("`{", start + 1);
  const end = contract.indexOf("}`", start);
  return contract.slice(start + 2, end).replace(/[[\]{}]/g, ",").split(",").map((part) => part.trim().replace(/:.*$/, "")).filter(Boolean);
}
/** The field names of `pub struct name` in a Rust file of the Secrets crate, in order. */
function rustFields(file: string, name: string, pub = true): string[] {
  const text = readFileSync(join(ROOT, "crates/plugins/secrets/src", file), "utf8");
  const start = text.indexOf(`${pub ? "pub " : ""}struct ${name} {`);
  expect(start, `${file} declares ${name}`).toBeGreaterThanOrEqual(0);
  const body = text.slice(start, text.indexOf("\n}", start));
  return [...body.matchAll(/^\s+(?:pub )?([a-z_0-9]+):/gm)].map((match) => match[1]!);
}
/** A field list as plain strings, to compare with text. */
const names = (list: readonly PropertyKey[]): string[] => list.map(String);
/** The value of a `pub const NAME: usize = N;` in a Rust file of the Secrets crate. */
const rustConst = (file: string, name: string): number => Number(new RegExp(`pub const ${name}: usize = ([0-9_]+);`).exec(readFileSync(join(ROOT, "crates/plugins/secrets/src", file), "utf8"))![1]!.replace(/_/g, ""));

test("the action ids are the contract's", () => {
  for (const id of [VAULT_OWNER_LIST_ACTION, VAULT_OWNER_HEAD_ACTION, VAULT_OWNER_GET_CHUNK_ACTION, VAULT_OWNER_PUT_CHUNK_ACTION, ROLE_STATUS_ACTION]) {
    expect(contract).toContain(`- \`${id}\` (`);
  }
});

test("the owner calls' shapes are the contract's, field for field", () => {
  expect(names(OWNER_FIELDS.OwnerVaultHead)).toEqual(braceFields("**`owner_head`** returns"));
  // `{after}` returns `{vaults: [{…}], next}`: the request, then the page and its entries.
  expect(names(OWNER_FIELDS.OwnerListRequest)).toEqual(braceFields("**`owner_list`** is"));
  expect(braceFields("**`owner_list`** is", 1)).toEqual(["vaults", ...names(OWNER_FIELDS.OwnerVaultEntry), "next"]);
  expect(names(OWNER_FIELDS.OwnerGetChunkRequest)).toEqual(braceFields("- `secrets.vault.owner_get_chunk` (read)"));
  // owner_put_chunk is put_chunk without its grant, plus the chain link, the proof and its digest, the write key and the wrap.
  expect(contract).toContain("the `put_chunk` fields without `grant`, plus `next_link` on every chunk, `write_proof` and `ciphertext_sha256` on chunk 0, and, on a create, `write_public_key` on chunk 0 and `wrap` on the final chunk");
  expect(names(OWNER_FIELDS.OwnerPutChunkRequest)).toEqual([...rustFields("plugin.rs", "PutChunkRequest").filter((field) => field !== "grant"), "next_link", "write_proof", "ciphertext_sha256", "write_public_key", "wrap"]);
});

test("the replies the owner calls reuse are the Rust structs'", () => {
  expect(names(OWNER_FIELDS.GetChunkResponse)).toEqual(rustFields("plugin.rs", "GetChunkResponse"));
  expect(names(OWNER_FIELDS.PutChunkResponse)).toEqual(rustFields("plugin.rs", "PutChunkResponse"));
  expect(names(OWNER_FIELDS.WriteReceipt)).toEqual(rustFields("store.rs", "WriteReceipt"));
  expect(names(OWNER_FIELDS.RoleStatusReply)).toEqual(rustFields("plugin.rs", "RoleStatusOutput", false));
});

test("the size limits are the host's", () => {
  expect(MAX_VAULT_CHUNK_BYTES).toBe(rustConst("plugin.rs", "MAX_VAULT_CHUNK_BYTES"));
  expect(contract).toContain(`at most ${MAX_WRAP_BYTES.toLocaleString("en-US")} bytes`);
  expect(contract).toContain(`a client sends a create's later chunks in chunks of at most ${CREATE_CHUNK_BYTES / 1024} KiB`);
  expect(contract).toContain(`so it holds at most ${CREATE_FIRST_CHUNK_BYTES} bytes of the file; chunk 0 of a later write holds at most ${WRITE_FIRST_CHUNK_BYTES / 1024} KiB`);
});
