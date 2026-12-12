/* @ts-self-types="./infraternal_browser_signer.d.ts" */
// SPDX-License-Identifier: AGPL-3.0-only
// Placeholder for the wasm-bindgen loader that scripts/build-browser-signer-wasm writes here
// (#801 U5). It has the generated module's exports so the web app compiles and its tests run;
// loading it always fails. A build-std run of the build script replaces this file.

/** Why every call here fails. */
const PLACEHOLDER = "the roster signer WebAssembly is not built in this checkout (scripts/build-browser-signer-wasm)";

/** Placeholder for the signed genesis; never made. */
export class TabGenesis {
    constructor() { throw new Error(PLACEHOLDER); }
}

/** Placeholder for a new seed and its signer; never made. */
export class TabNewSigner {
    constructor() { throw new Error(PLACEHOLDER); }
}

/** Placeholder for the roster signer; never made. */
export class TabSigner {
    constructor() { throw new Error(PLACEHOLDER); }
}

/** Placeholder for the synchronous loader; always throws. */
export function initSync() { throw new Error(PLACEHOLDER); }

/** Placeholder for the loader; always rejects. */
export default async function __wbg_init() { throw new Error(PLACEHOLDER); }
