/* tslint:disable */
/* eslint-disable */
// Placeholder for the declarations scripts/build-browser-signer-wasm writes here (#801 U5): the
// classes as wasm-bindgen generates them from crates/infraternal-browser-signer. A build-std run
// of the build script replaces this file.

/**
 * The answer of [`TabSigner::sign_genesis`].
 */
export class TabGenesis {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The 108-byte anchor to seal and save.
     */
    anchor(): Uint8Array;
    /**
     * Bytes for `roster-genesis-finish`.
     */
    bytes(): Uint8Array;
    /**
     * How many offered hosts were left out.
     */
    set_aside(): number;
}

/**
 * A new random seed, returned once to be wrapped, with its signer.
 */
export class TabNewSigner {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Make a new seed.
     *
     * # Errors
     * The platform random source failed.
     */
    constructor();
    /**
     * The seed bytes, once; the caller wraps and then zeroes them.
     */
    take_seed(): Uint8Array | undefined;
    /**
     * The signer, once.
     */
    take_signer(): TabSigner | undefined;
}

/**
 * The tab's roster signer; see [`RosterSigner`].
 */
export class TabSigner {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The signer for an unwrapped 64-byte seed.
     *
     * # Errors
     * The seed is not 64 bytes.
     */
    constructor(seed: Uint8Array | number[]);
    /**
     * The composite public key.
     */
    public_key(): Uint8Array;
    /**
     * Sign a genesis offer as an admin of the 16-byte `account`.
     *
     * # Errors
     * The refusal, as text.
     */
    sign_genesis(offer: Uint8Array | number[], account: Uint8Array | number[]): TabGenesis;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
