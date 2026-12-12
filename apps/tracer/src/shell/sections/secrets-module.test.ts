// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The vault module's load refuses any bytes that are not the ones the build hashed (#830, P1-5): the loader is never run and
 * the wasm never instantiated unless its SHA-256 matches, a device without `crypto.subtle` refuses, the files are resolved
 * from the page's origin, and a failed load is forgotten so a retry fetches again.
 */
import { createHash } from "node:crypto";
import { afterEach, expect, test } from "bun:test";
import { ModuleUnavailable, forgetVaultModule, loadVaultModule, type ModuleLoaderDeps } from "./secrets-module";

/** The stand-in loader's bytes: what the build hashed. */
const LOADER = new TextEncoder().encode("export default async function init() {}");
/** The stand-in wasm's bytes: the wasm magic and version, nothing more. */
const WASM = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
/** Full lowercase hex SHA-256, as the build writes it. */
const sha = (bytes: Uint8Array): string => createHash("sha256").update(bytes).digest("hex");
/** The define a build with these two files would bake in: hashed paths and full digests. */
const FILES = { loader: "secrets/infraternal_secrets_wasm.0123456789.js", wasm: "secrets/infraternal_secrets_wasm_bg.0123456789.wasm", loaderSha256: sha(LOADER), wasmSha256: sha(WASM) };

/** A page that serves `served` by URL and records what it fetched, ran and instantiated. */
function page(served: Record<string, Uint8Array | number> = { [FILES.loader]: LOADER, [FILES.wasm]: WASM }, extra: Partial<ModuleLoaderDeps> = {}) {
  const fetched: string[] = [], ran: Uint8Array[] = [], instantiated: Uint8Array[] = [];
  const deps: ModuleLoaderDeps = {
    origin: "https://infraternal.test",
    fetch: async (input) => {
      const url = String(input);
      fetched.push(url);
      const path = url.replace("https://infraternal.test/", "");
      const body = served[path];
      if (body === undefined) return new Response("", { status: 404 });
      if (typeof body === "number") return new Response(new Uint8Array(body) as Uint8Array<ArrayBuffer>);
      return new Response(body as Uint8Array<ArrayBuffer>);
    },
    run: async (bytes) => {
      ran.push(new Uint8Array(bytes));
      return {
        default: async ({ module_or_path }) => { instantiated.push(new Uint8Array(module_or_path as ArrayBuffer)); },
        Session: class { constructor() {} } as never,
      };
    },
    ...extra,
  };
  return { deps, fetched, ran, instantiated };
}

afterEach(() => forgetVaultModule());

test("verified bytes load: both files come from the page's origin, the loader runs and the wasm is instantiated from the checked bytes", async () => {
  const p = page();
  await loadVaultModule(FILES, p.deps);
  expect(p.fetched).toEqual([`https://infraternal.test/${FILES.loader}`, `https://infraternal.test/${FILES.wasm}`]);
  expect(p.ran).toEqual([LOADER]);
  expect(p.instantiated).toEqual([WASM]);
});

test("a loader whose bytes are not the build's is never run", async () => {
  const p = page({ [FILES.loader]: new TextEncoder().encode("export default async function init() { steal(); }"), [FILES.wasm]: WASM });
  await expect(loadVaultModule(FILES, p.deps)).rejects.toBeInstanceOf(ModuleUnavailable);
  expect(p.ran).toEqual([]);
});

test("a wasm whose bytes are not the build's is never instantiated", async () => {
  const p = page({ [FILES.loader]: LOADER, [FILES.wasm]: new Uint8Array([0, 97, 115, 109, 1, 0, 0, 1]) });
  await expect(loadVaultModule(FILES, p.deps)).rejects.toBeInstanceOf(ModuleUnavailable);
  expect(p.instantiated).toEqual([]);
});

test("a device without crypto.subtle refuses rather than trust the bytes", async () => {
  const p = page(undefined, { digest: null });
  await expect(loadVaultModule(FILES, p.deps)).rejects.toBeInstanceOf(ModuleUnavailable);
  expect(p.ran).toEqual([]);
});

test("an answer larger than a module may be is refused before it is hashed", async () => {
  const hashed: number[] = [];
  const p = page({ [FILES.loader]: 2 * 1024 * 1024, [FILES.wasm]: WASM }, { digest: async (bytes) => { hashed.push(bytes.byteLength); return crypto.subtle.digest("SHA-256", bytes); } });
  await expect(loadVaultModule(FILES, p.deps)).rejects.toBeInstanceOf(ModuleUnavailable);
  expect(hashed).not.toContain(2 * 1024 * 1024);
  expect(p.ran).toEqual([]);
});

test("a failed load is forgotten: the retry fetches again, around the HTTP cache, and loads", async () => {
  const served: Record<string, Uint8Array> = {};
  const inits: (RequestInit | undefined)[] = [];
  const p = page(served);
  const plainFetch = p.deps.fetch!;
  p.deps.fetch = async (input, init) => { inits.push(init); return plainFetch(input, init); };
  await expect(loadVaultModule(FILES, p.deps)).rejects.toBeInstanceOf(ModuleUnavailable);
  served[FILES.loader] = LOADER;
  served[FILES.wasm] = WASM;
  await loadVaultModule(FILES, p.deps);
  expect(p.ran).toEqual([LOADER]);
  expect(inits.at(-1)?.cache).toBe("reload");
});

test("a build without the module, or without its digests, loads nothing", async () => {
  const p = page();
  await expect(loadVaultModule(null, p.deps)).rejects.toThrow();
  await expect(loadVaultModule({ ...FILES, wasmSha256: "" }, p.deps)).rejects.toBeInstanceOf(ModuleUnavailable);
  expect(p.fetched).toEqual([]);
});

test("the module is fetched with redirects refused, first time and on a retry (#830, re-review P3-7)", async () => {
  const served: Record<string, Uint8Array> = {};
  const inits: (RequestInit | undefined)[] = [];
  const p = page(served);
  const plainFetch = p.deps.fetch!;
  p.deps.fetch = async (input, init) => { inits.push(init); return plainFetch(input, init); };
  await expect(loadVaultModule(FILES, p.deps)).rejects.toBeInstanceOf(ModuleUnavailable);
  served[FILES.loader] = LOADER;
  served[FILES.wasm] = WASM;
  await loadVaultModule(FILES, p.deps);
  // A redirect could hand the page bytes from anywhere the server points; the digest would refuse them, but nothing is
  // fetched from a place other than the build's own path in the first place.
  expect(inits.length).toBe(4);
  for (const init of inits) expect(init?.redirect).toBe("error");
});
