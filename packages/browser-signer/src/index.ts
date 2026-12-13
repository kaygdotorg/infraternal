// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The browser side of the person's roster signer (#801 U5, D449): the loader for the signer
 * WebAssembly and its classes.
 *
 * The module is `crates/infraternal-browser-signer`, built by `scripts/build-browser-signer-wasm`
 * into `../vendor/`. It is its own module, apart from the browser mesh peer, so a tab that only
 * signs a roster genesis never downloads the mesh engine, and the peer's download never carries
 * the signer. Whether the two stay apart or the signer folds back into the peer is the owner's
 * open packaging call (D-M4); the crate's docs say how to fold it in.
 *
 * Load it with {@link loadBrowserSignerWasm} before making a {@link TabSigner} from the person's
 * seed (the web app makes and wraps the seed itself, `apps/tracer/src/roster-signer.ts`). The web app does that only on the page that has just made the owner's
 * account, and only when the server says a genesis is needed
 * (`apps/tracer/src/roster-genesis.on-demand.ts`). The offline shell leaves the module out
 * (`apps/tracer/precache.ts`, `SIGNER_WASM`), so neither an ordinary sign-in nor the offline
 * install ever downloads it.
 *
 * A checkout whose `../vendor/infraternal_browser_signer_bg.wasm` is 8 bytes holds placeholders:
 * the real files come from a build-std run of the build script. The placeholder loader rejects.
 */

import initWasm, { type InitOutput } from "../vendor/infraternal_browser_signer";
import wasmUrl from "../vendor/infraternal_browser_signer_bg.wasm" with { type: "file" };

export { TabGenesis, TabSigner } from "../vendor/infraternal_browser_signer";

/** The module once loaded, shared by every caller; cleared after a failed load so the next call retries. */
let loading: Promise<InitOutput> | undefined;

/**
 * Fetch and instantiate the signer WebAssembly once per page.
 *
 * @param wasmUrlOverride where to fetch the module from; tests and other hosts pass their own.
 * @param fetchImpl the fetch to use; defaults to the page's.
 * @throws when the fetch fails or answers with an error status, or the module does not
 *   instantiate. A later call tries again.
 */
export function loadBrowserSignerWasm(
  wasmUrlOverride?: string | URL,
  fetchImpl: typeof fetch = globalThis.fetch.bind(globalThis),
): Promise<InitOutput> {
  if (!loading) {
    const attempt = (async () => {
      const response = await fetchImpl(String(wasmUrlOverride ?? wasmUrl));
      if (!response.ok) throw new Error(`Failed to fetch the roster signer WASM: ${response.status}`);
      return initWasm({ module_or_path: response });
    })();
    loading = attempt;
    attempt.catch(() => {
      if (loading === attempt) loading = undefined;
    });
  }
  return loading;
}
