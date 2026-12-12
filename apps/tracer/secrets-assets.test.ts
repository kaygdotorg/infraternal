// SPDX-License-Identifier: AGPL-3.0-only
/** Checks how the build places a prebuilt Secrets vault module: hashed names, nothing without a folder, a clear stop for half a module (#830). */
import { expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { mkdtemp, readFile, readdir, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { FINGERPRINTED_NAME } from "./fingerprint";
import { SECRETS_LOADER_FILE, SECRETS_LOADER_PATH, SECRETS_WASM_FILE, VAULT_CALLS, missingVaultCalls, placeSecretsModule } from "./secrets-assets";

/** A loader shaped as wasm-bindgen's `--target web` output writes it, with the session methods `calls`. */
const loaderWith = (calls: readonly string[]): string =>
  `export default async function init() {}\nexport class Session {\n${calls.map((name) => `    /**\n     * ${name}\n     */\n    ${name}(a, b) {\n        return wasm.session_${name}(this.__wbg_ptr, a, b);\n    }`).join("\n")}\n}\n`;
/** A loader with every vault call. */
const VAULT_LOADER = loaderWith(VAULT_CALLS);

/** A fresh empty folder. */
const folder = (name: string): Promise<string> => mkdtemp(`${tmpdir()}/${name}-`);

test("no folder places nothing and tells the page there is no module", async () => {
  const dist = await folder("dist");
  expect(await placeSecretsModule(undefined, dist)).toBeNull();
  expect(await readdir(dist)).toEqual([]);
});

test("both files are copied under content-hashed names the server caches and the transfer gate accepts", async () => {
  const source = await folder("secrets-wasm");
  await writeFile(`${source}/${SECRETS_LOADER_FILE}`, VAULT_LOADER);
  await writeFile(`${source}/${SECRETS_WASM_FILE}`, new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]));
  const dist = await folder("dist");
  const placed = await placeSecretsModule(source, dist);
  expect(placed).not.toBeNull();
  expect(SECRETS_LOADER_PATH.test(placed!.loader)).toBe(true);
  expect(placed!.wasm).toMatch(/^secrets\/infraternal_secrets_wasm_bg\.[0-9a-f]{10}\.wasm$/);
  expect(FINGERPRINTED_NAME.test(placed!.loader)).toBe(true);
  // The wasm too: the server caches it for good only when its name has that shape (web_assets.rs `fingerprinted`, #830 P3).
  expect(FINGERPRINTED_NAME.test(placed!.wasm)).toBe(true);
  expect(await readFile(`${dist}/${placed!.loader}`, "utf8")).toBe(VAULT_LOADER);
  expect([...await readFile(`${dist}/${placed!.wasm}`)].slice(0, 4)).toEqual([0, 97, 115, 109]);
  // The full digests the page checks the fetched bytes against (#830, P1-5): of the placed bytes, not a prefix.
  const sha = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");
  expect(placed!.loaderSha256).toBe(sha(await readFile(`${dist}/${placed!.loader}`)));
  expect(placed!.wasmSha256).toBe(sha(await readFile(`${dist}/${placed!.wasm}`)));
});

test("a folder without the wasm stops the build and says how to make it", async () => {
  const source = await folder("secrets-wasm");
  await writeFile(`${source}/${SECRETS_LOADER_FILE}`, VAULT_LOADER);
  await expect(placeSecretsModule(source, await folder("dist"))).rejects.toThrow(`has no ${SECRETS_WASM_FILE}`);
});

test("a module without the vault calls stops the build and names what is missing (#830, P3)", async () => {
  const source = await folder("secrets-wasm");
  // A build without the `vault` feature: the session can unlock, but has no vault calls.
  await writeFile(`${source}/${SECRETS_LOADER_FILE}`, loaderWith(["lockState", "unlockWithPasskey", "lock"]));
  await writeFile(`${source}/${SECRETS_WASM_FILE}`, new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]));
  const dist = await folder("dist");
  await expect(placeSecretsModule(source, dist)).rejects.toThrow("without the vault calls (createVault");
  expect(missingVaultCalls(VAULT_LOADER)).toEqual([]);
  expect(missingVaultCalls("export default 1")).toContain("Session");
  // A name that only appears in a call or a comment is not a method.
  expect(missingVaultCalls(VAULT_LOADER.replace("    sealVault(a, b) {", "    // sealVault(a, b) {"))).toEqual(["sealVault"]);
});

test("the placed file is the very bytes that were checked and hashed: the source is read once (#830, re-review P3-7)", async () => {
  const source = await folder("secrets-wasm");
  await writeFile(`${source}/${SECRETS_LOADER_FILE}`, VAULT_LOADER);
  // The wasm is a pipe with one writer: its bytes can be read once and only once. A copy of the source after its check
  // reads it a second time, which here fails; on a folder that changed meanwhile it would place bytes the digest does not
  // describe.
  const wasm = `${source}/${SECRETS_WASM_FILE}`;
  expect(Bun.spawnSync(["mkfifo", wasm]).exitCode).toBe(0);
  const checked = new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]);
  const fed = writeFile(wasm, checked);
  const dist = await folder("dist");
  const placed = await placeSecretsModule(source, dist);
  await fed;
  expect(placed!.wasmSha256).toBe(createHash("sha256").update(checked).digest("hex"));
  expect([...await readFile(`${dist}/${placed!.wasm}`)]).toEqual([...checked]);
});
