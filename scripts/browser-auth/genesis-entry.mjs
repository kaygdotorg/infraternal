/**
 * Bundles the web app's own roster signer and genesis modules for the browser auth probe
 * (check.mjs, #1171). The probe makes the owner's signer seed, wraps it for the new passkey,
 * saves the wrap and signs the roster genesis with exactly the code the owner's page runs, so the
 * setup it finishes is the one the product finishes (D26 as amended on 2026-12-12).
 *
 * `loadBrowserSignerWasm` is exposed so the probe can load the signer WASM from the path its
 * page route serves before anything asks for it; every later load reuses that module.
 */
import { newSignerSalt, signerPrfInput, newSignerSeed, sealSignerSeed } from '../../apps/tracer/src/roster-signer.ts';
import { makeRosterGenesis, signerPublicKey } from '../../apps/tracer/src/roster-genesis.on-demand.ts';
import { loadBrowserSignerWasm } from '../../packages/browser-signer/src/index.ts';

globalThis.genesisBrowser = {
  newSignerSalt, signerPrfInput, newSignerSeed, sealSignerSeed, makeRosterGenesis, signerPublicKey, loadBrowserSignerWasm,
};
