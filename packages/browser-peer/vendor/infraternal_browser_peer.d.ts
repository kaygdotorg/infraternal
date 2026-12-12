/* tslint:disable */
/* eslint-disable */

/**
 * One encrypted `WireGuard` peer tunnel with bounded IPv4/UDP message framing.
 */
export class BrowserPeer {
    private constructor();
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Create the initial `WireGuard` handshake initiation datagram.
     *
     * # Errors
     * Returns a JavaScript error string if the handshake packet cannot be created.
     */
    initiate(): Uint8Array;
    /**
     * Poll `WireGuard` timers and return a datagram to send to the relay, or an empty buffer.
     */
    poll_timer(): Uint8Array;
    /**
     * Process one incoming `WireGuard` datagram and return tagged events:
     * - `[0][u16 BE len][wg_datagram]` for outbound relay datagrams
     * - `[1][u32 BE len][app_message]` for complete decrypted application messages
     *
     * # Errors
     * Returns a JavaScript error string if the datagram or inner segment is invalid.
     */
    receive_datagram(frame: Uint8Array | number[]): Uint8Array;
    /**
     * Encrypt one application message into length-prefixed `WireGuard` datagrams (`[u16 BE len][bytes]...`).
     *
     * # Errors
     * Returns a JavaScript error string if the message exceeds the size limit or encryption fails.
     */
    send_message(payload: Uint8Array | number[]): Uint8Array;
}

/**
 * A join request the tab opened; see [`JoinApproval`]. Call `free()` when the screen
 * is done with it.
 */
export class JoinRequest {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * True when the host joins the mesh (it offered a `WireGuard` key).
     */
    in_mesh(): boolean;
    /**
     * The host's 16-byte installation ID.
     */
    installation_id(): Uint8Array;
    /**
     * `system` or `user`.
     */
    mode(): string;
    /**
     * The host's name, as it sent it (ASCII letters, digits, `.`, `_`, `-`).
     */
    name(): string;
    /**
     * Check the request; see [`JoinApproval::open`]. `secret` is zeroed in place.
     *
     * # Errors
     * A `kind: detail` string.
     */
    constructor(secret: Uint8Array, offer: Uint8Array | number[], identity_key: Uint8Array | number[], tag_machine: Uint8Array | number[]);
    /**
     * `add`, `replace`, `anchor` or `refuse:<retired|keys-in-use|remove-first|
     * host-limit|key-history-full>`, from the tab's verified roster.
     */
    operation(roster: RosterPin): string;
    /**
     * The uid of a user install, or `undefined`.
     */
    uid(): number | undefined;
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
     *
     * # Errors
     * Throws a JavaScript error string if the browser has no Web Crypto random source.
     */
    constructor();
    /**
     * Create a [`BrowserPeer`] for the node of a completed post-quantum `handshake`.
     *
     * The node key, host and preshared key all come from the handshake, so JavaScript cannot
     * pair a verified exchange with a different node key.
     *
     * # Errors
     * Returns a JavaScript error string if the handshake has not completed or an address slice
     * has the wrong length.
     */
    peer(handshake: PqHandshake, local_ipv4: Uint8Array | number[], remote_ipv4: Uint8Array | number[]): BrowserPeer;
    /**
     * Return the 32-byte X25519 public key to send to the server when requesting a relay lease.
     */
    public_bytes(): Uint8Array;
}

/**
 * One browser attempt of the post-quantum exchange, a thin wrapper over [`Initiator`].
 *
 * Create it after relay admission, send [`PqHandshake::hello`]'s fragments on the link, feed
 * each incoming fragment to [`PqHandshake::receive`] until it returns `true`, then call
 * [`super::LocalKey::peer`].
 */
export class PqHandshake {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * Return the hello as length-prefixed relay datagrams (`[u16 BE len][datagram]...`).
     *
     * # Errors
     * Returns a JavaScript error string if the key does not fit a message.
     */
    hello(): Uint8Array;
    /**
     * Start an attempt bound to both `WireGuard` keys, the lease's target host and the pair
     * token, trusting only the caller's roster pin: `node_host_id` (the 16-byte host the
     * caller means to reach) and `node_identity` (that host's raw composite public key).
     * Neither pin value is ever taken from the lease response.
     *
     * The transcript binds `lease_target_host_id`, and the node proof only verifies when it
     * equals `node_host_id`, so a lease that names another host fails here.
     *
     * # Errors
     * Returns a JavaScript error string if a key or identifier has the wrong length, the
     * identity key does not parse, or the platform has no random source.
     */
    constructor(node_host_id: Uint8Array | number[], node_identity: Uint8Array | number[], browser_wg: Uint8Array | number[], node_wg: Uint8Array | number[], lease_target_host_id: Uint8Array | number[], pair_token: Uint8Array | number[]);
    /**
     * Feed one reply fragment; return `true` once the reply verified and the key exists.
     *
     * # Errors
     * Returns a JavaScript error string on a malformed fragment, a refused node proof, or a
     * KEM failure. The attempt is then over.
     */
    receive(datagram: Uint8Array | number[]): boolean;
}

/**
 * A roster the tab verified; see [`TabRoster`].
 */
export class RosterPin {
    free(): void;
    [Symbol.dispose](): void;
    /**
     * The anchor bytes to save and seal now.
     */
    anchor(): Uint8Array;
    /**
     * The checkpoint bytes for the browser's saved copy.
     */
    checkpoint(): Uint8Array;
    /**
     * The verified generation (a roster has far fewer than 2^53 generations).
     */
    generation(): number;
    /**
     * Verify a roster; see [`TabRoster::open`]. `saved_anchor`, `saved_checkpoint` and
     * `saved_pin` come together or not at all, and `changes` is `[u32 BE length][change]...`.
     *
     * # Errors
     * A `kind: detail` string (see the module docs).
     */
    constructor(anchor: Uint8Array | number[], saved_anchor: Uint8Array | number[] | null | undefined, saved_checkpoint: Uint8Array | number[] | null | undefined, saved_pin: Uint8Array | number[] | null | undefined, genesis: Uint8Array | number[] | null | undefined, changes: Uint8Array | number[]);
    /**
     * The composite identity key the roster lists for the 16-byte `host_id`, or
     * `undefined` when the host is not a roster member.
     */
    node_identity(host_id: Uint8Array | number[]): Uint8Array | undefined;
    /**
     * The pin bytes for the browser's saved copy.
     */
    pin(): Uint8Array;
}

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_browserpeer_free: (a: number, b: number) => void;
    readonly __wbg_joinrequest_free: (a: number, b: number) => void;
    readonly __wbg_localkey_free: (a: number, b: number) => void;
    readonly __wbg_pqhandshake_free: (a: number, b: number) => void;
    readonly __wbg_rosterpin_free: (a: number, b: number) => void;
    readonly browserpeer_initiate: (a: number, b: number) => void;
    readonly browserpeer_poll_timer: (a: number, b: number) => void;
    readonly browserpeer_receive_datagram: (a: number, b: number, c: number, d: number) => void;
    readonly browserpeer_send_message: (a: number, b: number, c: number, d: number) => void;
    readonly joinrequest_in_mesh: (a: number) => number;
    readonly joinrequest_installation_id: (a: number, b: number) => void;
    readonly joinrequest_mode: (a: number, b: number) => void;
    readonly joinrequest_name: (a: number, b: number) => void;
    readonly joinrequest_new: (a: number, b: number, c: number, d: any, e: number, f: number, g: number, h: number, i: number, j: number) => void;
    readonly joinrequest_operation: (a: number, b: number, c: number) => void;
    readonly joinrequest_uid: (a: number) => number;
    readonly localkey_generate: (a: number) => void;
    readonly localkey_peer: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => void;
    readonly localkey_public_bytes: (a: number, b: number) => void;
    readonly pqhandshake_hello: (a: number, b: number) => void;
    readonly pqhandshake_new: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number) => void;
    readonly pqhandshake_receive: (a: number, b: number, c: number, d: number) => void;
    readonly rosterpin_anchor: (a: number, b: number) => void;
    readonly rosterpin_checkpoint: (a: number, b: number) => void;
    readonly rosterpin_generation: (a: number) => number;
    readonly rosterpin_new: (a: number, b: number, c: number, d: number, e: number, f: number, g: number, h: number, i: number, j: number, k: number, l: number, m: number) => void;
    readonly rosterpin_node_identity: (a: number, b: number, c: number, d: number) => void;
    readonly rosterpin_pin: (a: number, b: number) => void;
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
