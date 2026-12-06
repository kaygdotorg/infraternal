// SPDX-License-Identifier: AGPL-3.0-only
/** Browser entry points generated from the shared composite signer. */
declare module "#extension-signature" {
  /** Initialize the WASM binary packaged in the extension. */
  export default function init(options: { module_or_path: URL }): Promise<unknown>;
  /** Generate a public key and put its seeds in the caller's buffer. */
  export function generate_profile_key(seeds: Uint8Array): Uint8Array;
  /** Return the fixed browser profile domain used by the native verifier. */
  export function profile_context(): string;
  /** Return the combined seed length for the caller's buffer. */
  export function profile_seed_bytes(): number;
  /** Sign a browser profile transcript with the supplied composite key. */
  export function sign_profile(seeds: Uint8Array, message: Uint8Array): Uint8Array;
}
