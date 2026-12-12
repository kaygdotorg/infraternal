// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Finds and loads the Secrets vault module: the Secrets core compiled to WebAssembly (D419), with the vault client (#830).
 *
 * The build places the module's two files under content-hashed names (`apps/tracer/secrets-assets.ts`) and tells this file
 * where they are, with the full SHA-256 of each, through the `__SECRETS_MODULE__` define; a build without the module says
 * `null`, and then the app has no Secrets section. Nothing here is part of the bundle's first screen: {@link loadVaultModule}
 * fetches both files the first time Secrets needs them and refuses any byte that is not the build's (#830, P1-5).
 *
 * {@link VaultSession} names exactly the calls the web app makes on the module's `Session`
 * (`crates/plugins/secrets/wasm/src/lib.rs` and `vault.rs`). Every key stays inside the module: what crosses to the page is
 * JSON text of item names and plain values, one secret value when asked for it, and ciphertext.
 */
import type { SecretsModuleFiles } from "../../../secrets-assets";
import { SecretsMessage } from "./secrets-source";

/**
 * The module's reason when {@link VaultSession.openVault} refuses a reported write key that is not the vault's own: another
 * party made or replaced the vault. The page tells it apart from a file that does not read by this exact text.
 */
export const FOREIGN_WRITE_KEY = "the vault's stored write key is not its own";

/** Set by the build (apps/tracer/build.ts): the module's two paths and digests, or null when this build has no module. */
declare const __SECRETS_MODULE__: SecretsModuleFiles | null | undefined;

/**
 * One locked-or-unlocked session of the vault module, for one account on this page. Every method may throw a plain
 * `Error` whose message is the core's short reason; none carries a secret.
 */
export interface VaultSession {
  /** `awaiting-passkey`, `no-passkey-key`, `waiting` or `unlocked`. */
  lockState(): string;
  /** Opens the account key with the passkey's PRF output and the account's passkey wrap (JSON). The module wipes its copy of `prf`. */
  unlockWithPasskey(prf: Uint8Array, wrapJson: string): void;
  /** Forgets the account key and every open vault. */
  lock(): void;
  /** Releases the module's memory for this session. The session is unusable afterwards. */
  free(): void;
  /** Makes an empty vault named `name` (sealed inside its file) and keeps it open: `{vault_id, wrap, binding}` as JSON. */
  createVault(name: string): string;
  /**
   * Opens a stored vault from its wrap (JSON), its stored file (JSON), the pinned binding, the newest generation seen and
   * the write key its storing device reports, as the short form a list gives or the full key a head gives. The module
   * refuses the open unless that key is the one the vault key makes (JU5 P2): it is the only place the key is compared, and
   * its refusal then reads {@link FOREIGN_WRITE_KEY}.
   */
  openVault(vaultId: string, wrapJson: string, envelopeJson: string, binding: string, minGeneration: number, writeKey: string): void;
  /** The open vault's items as JSON, each secret value left out (null, with `secret: true`). */
  vaultItems(vaultId: string): string;
  /** One field's value, secrets included. */
  revealField(vaultId: string, itemId: string, fieldId: string): string;
  /** Adds an item (`fields` is a JSON array of `{id, key, type, value}`) and returns its id. */
  addItem(vaultId: string, name: string, kind: string, fieldsJson: string): string;
  /** Replaces an item's name and fields; the old version goes into its history. */
  replaceItem(vaultId: string, itemId: string, name: string, fieldsJson: string): void;
  /** The generation the open vault is at: the expected generation of the next write. */
  vaultGeneration(vaultId: string): number;
  /** Seals the open vault into the file for its next generation (JSON). Changes nothing until {@link vaultCommitted}. */
  sealVault(vaultId: string, requestId: string): string;
  /**
   * Signs the upload of `envelopeJson`, the exact text {@link sealVault} made last, and returns the plan as JSON
   * ({@link UploadPlan}): the composite proof for chunk 0, the key on a create, and every chunk's place and link
   * (contracts/secrets.md §4a, D434). A create passes `wrapJson`, the exact wrap text sent on its last chunk; a later write
   * passes "". Made after {@link sealVault} and before {@link vaultCommitted}.
   */
  vaultSignUpload(vaultId: string, envelopeJson: string, wrapJson: string, firstChunkBytes: number, chunkBytes: number): string;
  /** The open vault's name, read from inside its file: the server and the host never see it. */
  vaultName(vaultId: string): string;
  /** Takes the file the node stored as the vault's new state. */
  vaultCommitted(vaultId: string, envelopeJson: string): void;
  /** Forgets one open vault and its key. */
  closeVault(vaultId: string): void;
}

/** What {@link VaultSession.vaultSignUpload} returns, parsed: one signed upload. */
export interface UploadPlan {
  /** The generation the write replaces, 0 for a create. */
  readonly expected_generation: number;
  /** The request id inside the file. */
  readonly request_id: string;
  /** The file's length in UTF-8 bytes. */
  readonly total_bytes: number;
  /** The composite proof (unpadded base64url), sent on chunk 0. */
  readonly write_proof: string;
  /** The write key (unpadded base64url), sent on chunk 0 of a create; null on a later write. */
  readonly write_public_key: string | null;
  /** The short form of the write key, as a host lists it. */
  readonly write_key_sha256: string;
  /** Lowercase hex SHA-256 of the signed message, which a host's signed save receipt will name (#887). */
  readonly write_digest: string;
  /** The chunks in upload order: bytes `offset..offset + len` of the file, sent with `next_link`. */
  readonly chunks: readonly { readonly offset: number; readonly len: number; readonly next_link: string }[];
}

/** The loaded module: a way to make sessions. */
export interface VaultModule {
  /** A locked session for `deviceId` of the account `accountId`. */
  newSession(accountId: string, deviceId: string): VaultSession;
}

/** The module's two files in this build, or null when the build has none (and under `bun test`, where nothing defines it). */
export const secretsModuleFiles = (): SecretsModuleFiles | null => (typeof __SECRETS_MODULE__ === "undefined" ? null : __SECRETS_MODULE__);

/** The largest loader that is read: the generated loader is a few tens of KB. */
const MAX_LOADER_BYTES = 1024 * 1024;
/** The largest wasm that is read: the vault build is about 1 MB, so 16 MiB leaves room and no more. */
const MAX_WASM_BYTES = 16 * 1024 * 1024;

/** The words the page shows when the module cannot be used: what the person can do, never how the check works. */
const UNAVAILABLE = "Secrets couldn’t start. Check your connection and try again.";

/**
 * A refusal to load the module: the network, a size, or bytes that are not the ones this build shipped. It is a
 * {@link SecretsMessage}, so the page shows its words.
 */
export class ModuleUnavailable extends SecretsMessage {
  /** A refusal that tells the person to check the connection and try again. */
  constructor() { super(UNAVAILABLE); this.name = "ModuleUnavailable"; }
}

/** What the loader exports once run: its init and the `Session` class. */
interface LoaderExports {
  default(options: { module_or_path: BufferSource }): Promise<unknown>;
  Session: new (accountId: string, deviceId: string) => VaultSession;
}

/** The pieces a test replaces; the page uses the browser's own. */
export interface ModuleLoaderDeps {
  /** The page's origin the two paths are resolved against. */
  origin?: string;
  fetch?: (input: string, init?: RequestInit) => Promise<Response>;
  /** SHA-256 of the bytes; `null` is a device without `crypto.subtle`, which refuses. */
  digest?: ((bytes: ArrayBuffer) => Promise<ArrayBuffer>) | null;
  /** Runs the checked loader bytes as an ES module and returns its exports. */
  run?: (bytes: ArrayBuffer) => Promise<LoaderExports>;
}

/** Lower-case hex of `bytes`. */
const hex = (bytes: ArrayBuffer): string => [...new Uint8Array(bytes)].map((byte) => byte.toString(16).padStart(2, "0")).join("");

/**
 * Runs checked loader bytes from a `blob:` URL made of exactly those bytes, so what runs is what was hashed: importing the
 * file's own URL again would fetch it a second time, and that second answer is not the one checked. The loader is the
 * self-contained output of `wasm-bindgen --target web` (it imports nothing), and it looks for the wasm next to its own URL
 * only when no bytes are given, which never happens here. A future Content-Security-Policy must allow `blob:` scripts.
 */
async function runFromBlob(bytes: ArrayBuffer): Promise<LoaderExports> {
  const url = URL.createObjectURL(new Blob([bytes], { type: "text/javascript" }));
  try {
    return await import(/* @vite-ignore */ url) as LoaderExports;
  } finally {
    URL.revokeObjectURL(url);
  }
}

/** The one load in flight or done; a failed load is forgotten so a retry fetches again. */
let loading: Promise<VaultModule> | undefined;
/** How many loads were started: every load after the first goes around the HTTP cache, so a bad stored copy cannot stick. */
let attempts = 0;

/** Forgets the loaded module, so the next {@link loadVaultModule} starts over. For tests. */
export function forgetVaultModule(): void {
  loading = undefined;
  attempts = 0;
}

/**
 * Fetches both files, checks each against the SHA-256 the build embedded, and only then runs the loader and instantiates the
 * wasm from the checked bytes (#830, P1-5). Each step can only refuse:
 *
 * 1. both paths resolve against the page's origin (`location.origin`), never `document.baseURI`, which a `<base>` element
 *    could point elsewhere;
 * 2. a failed fetch or a status other than 200 refuses;
 * 3. an answer larger than the file may be refuses before it is hashed;
 * 4. the bytes are hashed with `crypto.subtle` and compared with the build's digest; a device without it refuses, never
 *    trusts;
 * 5. the loader runs from a `blob:` URL of the checked bytes, and the wasm is handed over as the checked bytes, so nothing is
 *    fetched again after the check.
 *
 * Memoised: every caller shares one module, and a failure is forgotten so the next call tries again.
 * @throws {@link ModuleUnavailable} when the files cannot be fetched or are not this build's; an Error when the build has none
 */
export function loadVaultModule(files: SecretsModuleFiles | null = secretsModuleFiles(), deps: ModuleLoaderDeps = {}): Promise<VaultModule> {
  if (!files) return Promise.reject(new Error("this build has no Secrets module"));
  const origin = deps.origin ?? location.origin;
  const doFetch = deps.fetch ?? ((input: string, init?: RequestInit) => fetch(input, init));
  const digest = deps.digest === undefined ? (typeof crypto !== "undefined" && crypto.subtle ? (bytes: ArrayBuffer) => crypto.subtle.digest("SHA-256", bytes) : null) : deps.digest;
  const run = deps.run ?? runFromBlob;

  /** The checked bytes of one file, or a refusal. */
  const checked = async (path: string, sha256: string, max: number, retry: boolean): Promise<ArrayBuffer> => {
    let response: Response;
    try {
      // A redirect is refused, not followed: the module comes only from the build's own path on this origin.
      response = await doFetch(new URL(path, `${origin}/`).href, retry ? { cache: "reload", credentials: "same-origin", redirect: "error" } : { credentials: "same-origin", redirect: "error" });
    } catch { throw new ModuleUnavailable(); }
    if (response.status !== 200) throw new ModuleUnavailable();
    const declared = Number(response.headers.get("content-length") ?? 0);
    if (declared > max) throw new ModuleUnavailable();
    let bytes: ArrayBuffer;
    try { bytes = await response.arrayBuffer(); } catch { throw new ModuleUnavailable(); }
    if (bytes.byteLength === 0 || bytes.byteLength > max) throw new ModuleUnavailable();
    if (digest === null) throw new ModuleUnavailable();
    let seen: string;
    try { seen = hex(await digest(bytes)); } catch { throw new ModuleUnavailable(); }
    if (seen !== sha256) throw new ModuleUnavailable();
    return bytes;
  };

  loading ??= (async (): Promise<VaultModule> => {
    const retry = attempts++ > 0;
    // Both digests are checked before either file is fetched, so a build that lacks one never fetches anything.
    if (!/^[0-9a-f]{64}$/.test(files.loaderSha256) || !/^[0-9a-f]{64}$/.test(files.wasmSha256)) throw new ModuleUnavailable();
    const [loaderBytes, wasmBytes] = await Promise.all([
      checked(files.loader, files.loaderSha256, MAX_LOADER_BYTES, retry),
      checked(files.wasm, files.wasmSha256, MAX_WASM_BYTES, retry),
    ]);
    const loader = await run(loaderBytes);
    await loader.default({ module_or_path: wasmBytes });
    return { newSession: (accountId, deviceId) => new loader.Session(accountId, deviceId) };
  })().catch((error: unknown) => { loading = undefined; throw error; });
  return loading;
}
