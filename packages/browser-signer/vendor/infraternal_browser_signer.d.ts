/* tslint:disable */
/* eslint-disable */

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
 * The tab's roster signer; see [`RosterSigner`].
 */
export class TabSigner {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The signer for an unwrapped 64-byte seed.
     *
     * The binding copies the JavaScript bytes into this module's memory; taking them as an
     * owned buffer lets that copy be wiped here, on every path, instead of being freed with
     * the seed still in it.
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
    readonly __wbg_tabgenesis_free: (a: number, b: number) => void;
    readonly __wbg_tabsigner_free: (a: number, b: number) => void;
    readonly tabgenesis_anchor: (a: number, b: number) => void;
    readonly tabgenesis_bytes: (a: number, b: number) => void;
    readonly tabgenesis_set_aside: (a: number) => number;
    readonly tabsigner_new: (a: number, b: number, c: number) => void;
    readonly tabsigner_public_key: (a: number, b: number) => void;
    readonly tabsigner_sign_genesis: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_export2: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export3: (a: number, b: number, c: number) => void;
    readonly __wbindgen_export4: (a: number, b: number) => number;
    readonly __wbindgen_export5: (a: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
