// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Puts the Secrets vault module into the web app's build, as two files of its own that the page fetches only when Secrets
 * opens (#830).
 *
 * The module is the Secrets core compiled to WebAssembly (D419) with the `vault` feature, built by
 * `INFRATERNAL_SECRETS_WASM_FEATURES=vault scripts/build-secrets-wasm <dir>`. That build needs cargo, and the web app's build
 * must not: so the build takes a folder that already holds the two files, named by `TRACER_SECRETS_WASM_DIR`, the way
 * `TRACER_SEARCH_ASSETS` hands over the search binding.
 *
 * - Folder given: both files are written (the bytes checked and hashed, read once) to `secrets/` under content-hashed names (`fingerprint.ts`), and the page learns the
 *   two paths and the full SHA-256 of each at build time through the `__SECRETS_MODULE__` define (`src/shell/sections/secrets-module.ts`). A folder that
 *   lacks either file stops the build with the reason, so a release cannot ship half a module. So does a loader without the
 *   vault calls the page makes ({@link VAULT_CALLS}): a module built without the `vault` feature would load and then fail at
 *   the first unlock.
 * - No folder: nothing is copied and the define is `null`; the app then has no Secrets section, as before.
 *
 * Neither file is part of the first screen or of the bundle: the loader is counted with the on-demand class by the transfer
 * gate, and the wasm is reported apart, like the search module's.
 */
import { createHash } from "node:crypto";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { contentHash, hashedName } from "./fingerprint";
import type { VaultSession } from "./src/shell/sections/secrets-module";

/** The loader `wasm-bindgen --target web` writes: an ES module whose default export instantiates the wasm. */
export const SECRETS_LOADER_FILE = "infraternal_secrets_wasm.js";
/** The compiled module itself. */
export const SECRETS_WASM_FILE = "infraternal_secrets_wasm_bg.wasm";
/** The folder under the build output that holds both, so the server and the gates can tell them apart. */
export const SECRETS_ASSET_DIR = "secrets";
/** The loader's name once placed: the transfer gate accepts exactly this shape as a content-hashed on-demand file. */
export const SECRETS_LOADER_PATH = /^secrets\/infraternal_secrets_wasm\.[0-9a-f]{10}\.js$/;

/**
 * Every call the page makes on the module's `Session` (`VaultSession` in `secrets-module.ts`), which the loader must define.
 * Typed against that interface, so a call the page starts making is added here or the type check fails. `free` is
 * wasm-bindgen's own and always there.
 */
const VAULT_CALL_SET: Record<Exclude<keyof VaultSession, "free">, true> = {
  lockState: true, unlockWithPasskey: true, lock: true, createVault: true, openVault: true, vaultItems: true, revealField: true,
  addItem: true, replaceItem: true, vaultGeneration: true, sealVault: true, vaultWriteKey: true, vaultWriteProof: true,
  vaultCreateProof: true, vaultName: true, vaultCommitted: true, closeVault: true,
};
/** The names of {@link VAULT_CALL_SET}. */
export const VAULT_CALLS = Object.keys(VAULT_CALL_SET) as readonly string[];

/**
 * The vault calls `loaderText` does not define. wasm-bindgen's `--target web` loader writes `export class Session` with one
 * method per exported function, each a line `name(args) {`.
 */
export function missingVaultCalls(loaderText: string): string[] {
  if (!/^export class Session\b/m.test(loaderText)) return ["Session", ...VAULT_CALLS];
  return VAULT_CALLS.filter((name) => !new RegExp(`^\\s+${name}\\([^)]*\\)\\s*\\{`, "m").test(loaderText));
}

/** Where the two files sit in the build output, relative to it: what the page fetches. */
export interface SecretsModuleFiles {
  /** The ES module loader, for example `secrets/infraternal_secrets_wasm.0123456789.js`. */
  readonly loader: string;
  /** The wasm the loader instantiates, for example `secrets/infraternal_secrets_wasm_bg.0123456789.wasm`. */
  readonly wasm: string;
  /** The full SHA-256 of the loader's bytes (64 lowercase hex digits): the page runs the loader only when its bytes match. */
  readonly loaderSha256: string;
  /** The full SHA-256 of the wasm's bytes: the page instantiates only matching bytes. */
  readonly wasmSha256: string;
}

/**
 * Copies a prebuilt vault module from `source` into `dist/secrets/` under content-hashed names.
 * @param source the out-dir of `scripts/build-secrets-wasm`, or undefined when the build has none
 * @param dist the build output folder
 * @returns the placed paths, or null when no folder was given
 * @throws when `source` is given but a file is missing or empty
 */
export async function placeSecretsModule(source: string | undefined, dist: string): Promise<SecretsModuleFiles | null> {
  if (!source) return null;
  await mkdir(join(dist, SECRETS_ASSET_DIR), { recursive: true });
  const placed: { name: string; sha256: string }[] = [];
  for (const file of [SECRETS_LOADER_FILE, SECRETS_WASM_FILE]) {
    const from = join(source, file);
    const bytes = await readFile(from).catch(() => undefined);
    if (!bytes?.byteLength) throw new Error(`TRACER_SECRETS_WASM_DIR has no ${file} (${from}); build it with INFRATERNAL_SECRETS_WASM_FEATURES=vault scripts/build-secrets-wasm`);
    if (file === SECRETS_LOADER_FILE) {
      const missing = missingVaultCalls(bytes.toString("utf8"));
      if (missing.length) throw new Error(`TRACER_SECRETS_WASM_DIR holds a module without the vault calls (${missing.join(", ")}); build it with INFRATERNAL_SECRETS_WASM_FEATURES=vault scripts/build-secrets-wasm`);
    }
    const name = hashedName(`${SECRETS_ASSET_DIR}/${file}`, contentHash(bytes));
    // The bytes written are the ones just checked and hashed: a second read of the source (a copy) could place other bytes
    // than the digest the page checks against, if the folder changed in between.
    await writeFile(join(dist, name), bytes);
    placed.push({ name, sha256: createHash("sha256").update(bytes).digest("hex") });
  }
  return { loader: placed[0]!.name, wasm: placed[1]!.name, loaderSha256: placed[0]!.sha256, wasmSha256: placed[1]!.sha256 };
}
