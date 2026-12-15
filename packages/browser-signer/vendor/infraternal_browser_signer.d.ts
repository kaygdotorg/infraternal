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
 * The answer of [`TabSigner::answer_join`], as `/auth/link-propose` takes it.
 */
export class TabJoinAnswer {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The genesis digest from the anchor.
     */
    genesis_digest(): Uint8Array;
    /**
     * `add`, `replace` or `anchor`.
     */
    operation(): string;
    /**
     * The pin the answer was made on.
     */
    pin(): Uint8Array;
    /**
     * The proposal bytes, or `undefined` for anchor only.
     */
    proposal(): Uint8Array | undefined;
    /**
     * `tag_approver` with a proposal, `tag_anchor` without one.
     */
    tag(): Uint8Array;
}

/**
 * The tab's roster signer; see [`RosterSigner`].
 *
 * The key is boxed so that making a signer returns a pointer: a key returned by value would
 * be copied through the binding's own frames, above the region [`scrubbed`] wipes.
 */
export class TabSigner {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Answer a device's join link; see [`RosterSigner::answer_join`].
     *
     * - `secret` is the link's 32-byte `s`, taken as an owned buffer so the copy in this
     *   module's memory is wiped on every path. The caller zeroes its own array.
     * - `offer`, `identity_key` and `tag_machine` are the server's bytes for the request.
     * - `anchor`, `checkpoint` and `pin` are the tab's verified head (`RosterPin`).
     * - `origin` is the page's own `location.origin`.
     * - `operation` is what the person approved: `add`, `replace` or `anchor`.
     *
     * The secret's parsed copy and the signing both stay inside [`scrubbed`], on every path.
     *
     * # Errors
     * A `kind: detail` string; the kinds are [`JoinAnswerError::kind`] and `secret`.
     */
    answer_join(secret: Uint8Array | number[], offer: Uint8Array | number[], identity_key: Uint8Array | number[], tag_machine: Uint8Array | number[], anchor: Uint8Array | number[], checkpoint: Uint8Array | number[], pin: Uint8Array | number[], origin: string, operation: string): TabJoinAnswer;
    /**
     * The signer for an unwrapped 64-byte seed.
     *
     * The binding copies the JavaScript bytes into this module's memory; taking them as an
     * owned buffer lets that copy be wiped here, on every path, instead of being freed with
     * the seed still in it. The key is expanded and boxed inside [`scrubbed`], so the copies
     * that expansion leaves on the stack are wiped before this returns.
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
     * Signing copies the seed into an admin key of its own, so it runs inside [`scrubbed`].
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
    readonly __wbg_tabjoinanswer_free: (a: number, b: number) => void;
    readonly __wbg_tabsigner_free: (a: number, b: number) => void;
    readonly tabgenesis_anchor: (a: number, b: number) => void;
    readonly tabgenesis_bytes: (a: number, b: number) => void;
    readonly tabgenesis_set_aside: (a: number) => number;
    readonly tabjoinanswer_genesis_digest: (a: number, b: number) => void;
    readonly tabjoinanswer_operation: (a: number, b: number) => void;
    readonly tabjoinanswer_pin: (a: number, b: number) => void;
    readonly tabjoinanswer_proposal: (a: number, b: number) => void;
    readonly tabjoinanswer_tag: (a: number, b: number) => void;
    readonly tabsigner_answer_join: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number, n: number, o: number, p: number, q: number, r: number, s: number, t: number) => void;
    readonly tabsigner_new: (a: number, b: number, c: number) => void;
    readonly tabsigner_public_key: (a: number, b: number) => void;
    readonly tabsigner_sign_genesis: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_export2: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export3: (a: number, b: number, c: number) => void;
    readonly __wbindgen_export4: (a: number, b: number) => number;
    readonly __wbindgen_export5: (a: number, b: number, c: number, d: number) => number;
    readonly __wbindgen_export6: (a: number) => void;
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
