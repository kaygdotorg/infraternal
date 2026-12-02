/* tslint:disable */
/* eslint-disable */

/**
 * One encrypted WireGuard peer tunnel with bounded IPv4/UDP message framing.
 */
export class BrowserPeer {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Create the initial WireGuard handshake initiation datagram.
     *
     * # Errors
     * Returns a JavaScript error string if the handshake packet cannot be created.
     */
    initiate(): Uint8Array;
    /**
     * Poll WireGuard timers and return a datagram to send to the relay, or an empty buffer.
     */
    poll_timer(): Uint8Array;
    /**
     * Process one incoming WireGuard datagram and return tagged events:
     * - `[0][u16 BE len][wg_datagram]` for outbound relay datagrams
     * - `[1][u32 BE len][app_message]` for complete decrypted application messages
     *
     * # Errors
     * Returns a JavaScript error string if the datagram or inner segment is invalid.
     */
    receive_datagram(frame: Uint8Array | number[]): Uint8Array;
    /**
     * Encrypt one application message into length-prefixed WireGuard datagrams (`[u16 BE len][bytes]...`).
     *
     * # Errors
     * Returns a JavaScript error string if the message exceeds the size limit or encryption fails.
     */
    send_message(payload: Uint8Array | number[]): Uint8Array;
}

/**
 * Per-session X25519 key pair held inside the packet core with no private-key export.
 *
 * The private key lives only in memory for the current session and is cleared on drop by
 * `StaticSecret`. Call [`LocalKey::public_bytes`] to obtain the 32-byte public key for lease
 * requests and peer configuration.
 */
export class LocalKey {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Generate a fresh per-session X25519 key pair using the browser's CSPRNG.
     */
    constructor();
    /**
     * Create a [`BrowserPeer`] configured with the remote peer's 32-byte public key and mesh IPv4 pair.
     *
     * # Errors
     * Returns a JavaScript error string when any key or address slice has the wrong length.
     */
    peer(remote_public_key: Uint8Array | number[], local_ipv4: Uint8Array | number[], remote_ipv4: Uint8Array | number[]): BrowserPeer;
    /**
     * Return the 32-byte X25519 public key to send to the server when requesting a relay lease.
     */
    public_bytes(): Uint8Array;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_browserpeer_free: (a: number, b: number) => void;
    readonly __wbg_localkey_free: (a: number, b: number) => void;
    readonly browserpeer_initiate: (a: number, b: number) => void;
    readonly browserpeer_poll_timer: (a: number, b: number) => void;
    readonly browserpeer_receive_datagram: (a: number, b: number, c: number, d: number) => void;
    readonly browserpeer_send_message: (a: number, b: number, c: number, d: number) => void;
    readonly localkey_generate: () => number;
    readonly localkey_peer: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number) => void;
    readonly localkey_public_bytes: (a: number, b: number) => void;
    readonly ring_core_0_17_14__bn_mul_mont: (a: number, b: number, c: number, d: number, e: number, f: number) => void;
    readonly __wbindgen_export: (a: number) => void;
    readonly __wbindgen_export2: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_add_to_stack_pointer: (a: number) => number;
    readonly __wbindgen_export3: (a: number) => void;
    readonly __wbindgen_export4: (a: number, b: number, c: number) => void;
    readonly __wbindgen_export5: (a: number, b: number) => number;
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
