/* @ts-self-types="./infraternal_browser_peer.d.ts" */

/**
 * One encrypted `WireGuard` peer tunnel with bounded IPv4/UDP message framing.
 */
export class BrowserPeer {
    static __wrap(ptr) {
        const obj = Object.create(BrowserPeer.prototype);
        obj.__wbg_ptr = ptr;
        BrowserPeerFinalization.register(obj, obj.__wbg_ptr, obj);
        return obj;
    }
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        BrowserPeerFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_browserpeer_free(ptr, 0);
    }
    /**
     * Create the initial `WireGuard` handshake initiation datagram.
     *
     * # Errors
     * Returns a JavaScript error string if the handshake packet cannot be created.
     * @returns {Uint8Array}
     */
    initiate() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.browserpeer_initiate(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            var r3 = getDataViewMemory0().getInt32(retptr + 4 * 3, true);
            if (r3) {
                throw takeFromExternrefTable0(r2);
            }
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * Poll `WireGuard` timers and return a datagram to send to the relay, or an empty buffer.
     * @returns {Uint8Array}
     */
    poll_timer() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.browserpeer_poll_timer(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * Process one incoming `WireGuard` datagram and return tagged events:
     * - `[0][u16 BE len][wg_datagram]` for outbound relay datagrams
     * - `[1][u32 BE len][app_message]` for complete decrypted application messages
     *
     * # Errors
     * Returns a JavaScript error string if the datagram or inner segment is invalid.
     * @param {Uint8Array | number[]} frame
     * @returns {Uint8Array}
     */
    receive_datagram(frame) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            const ptr0 = passArray8ToWasm0(frame, wasm.__wbindgen_export5);
            const len0 = WASM_VECTOR_LEN;
            wasm.browserpeer_receive_datagram(retptr, this.__wbg_ptr, ptr0, len0);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            var r3 = getDataViewMemory0().getInt32(retptr + 4 * 3, true);
            if (r3) {
                throw takeFromExternrefTable0(r2);
            }
            var v2 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v2;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * Encrypt one application message into length-prefixed `WireGuard` datagrams (`[u16 BE len][bytes]...`).
     *
     * # Errors
     * Returns a JavaScript error string if the message exceeds the size limit or encryption fails.
     * @param {Uint8Array | number[]} payload
     * @returns {Uint8Array}
     */
    send_message(payload) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            const ptr0 = passArray8ToWasm0(payload, wasm.__wbindgen_export5);
            const len0 = WASM_VECTOR_LEN;
            wasm.browserpeer_send_message(retptr, this.__wbg_ptr, ptr0, len0);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            var r3 = getDataViewMemory0().getInt32(retptr + 4 * 3, true);
            if (r3) {
                throw takeFromExternrefTable0(r2);
            }
            var v2 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v2;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
}
if (Symbol.dispose) BrowserPeer.prototype[Symbol.dispose] = BrowserPeer.prototype.free;

/**
 * A join request the tab opened; see [`JoinApproval`]. Call `free()` when the screen
 * is done with it.
 */
export class JoinRequest {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        JoinRequestFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_joinrequest_free(ptr, 0);
    }
    /**
     * True when the host joins the mesh (it offered a `WireGuard` key).
     * @returns {boolean}
     */
    in_mesh() {
        const ret = wasm.joinrequest_in_mesh(this.__wbg_ptr);
        return ret !== 0;
    }
    /**
     * The host's 16-byte installation ID.
     * @returns {Uint8Array}
     */
    installation_id() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.joinrequest_installation_id(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * `system` or `user`.
     * @returns {string}
     */
    mode() {
        let deferred1_0;
        let deferred1_1;
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.joinrequest_mode(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            deferred1_0 = r0;
            deferred1_1 = r1;
            return getStringFromWasm0(r0, r1);
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
            wasm.__wbindgen_export4(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * The host's name, as it sent it (ASCII letters, digits, `.`, `_`, `-`).
     * @returns {string}
     */
    name() {
        let deferred1_0;
        let deferred1_1;
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.joinrequest_name(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            deferred1_0 = r0;
            deferred1_1 = r1;
            return getStringFromWasm0(r0, r1);
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
            wasm.__wbindgen_export4(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * Check the request; see [`JoinApproval::open`]. `secret` is zeroed in place.
     *
     * # Errors
     * A `kind: detail` string.
     * @param {Uint8Array} secret
     * @param {Uint8Array | number[]} offer
     * @param {Uint8Array | number[]} identity_key
     * @param {Uint8Array | number[]} tag_machine
     */
    constructor(secret, offer, identity_key, tag_machine) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3;
            try {
                ptr0 = passArray8ToWasm0(secret, wasm.__wbindgen_export5);
                len0 = WASM_VECTOR_LEN;
                ptr1 = passArray8ToWasm0(offer, wasm.__wbindgen_export5);
                len1 = WASM_VECTOR_LEN;
                ptr2 = passArray8ToWasm0(identity_key, wasm.__wbindgen_export5);
                len2 = WASM_VECTOR_LEN;
                ptr3 = passArray8ToWasm0(tag_machine, wasm.__wbindgen_export5);
                len3 = WASM_VECTOR_LEN;
            } catch (e) {
                if (ptr3) { wasm.__wbindgen_export4(ptr3, len3 * 1, 1); }
                if (ptr2) { wasm.__wbindgen_export4(ptr2, len2 * 1, 1); }
                if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
                if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
                throw e;
            }
            wasm.joinrequest_new(retptr, ptr0, len0, secret, ptr1, len1, ptr2, len2, ptr3, len3);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            if (r2) {
                throw takeFromExternrefTable0(r1);
            }
            this.__wbg_ptr = r0;
            JoinRequestFinalization.register(this, this.__wbg_ptr, this);
            return this;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * `add`, `replace`, `anchor` or `refuse:<retired|keys-in-use|remove-first|
     * host-limit|key-history-full>`, from the tab's verified roster.
     * @param {RosterPin} roster
     * @returns {string}
     */
    operation(roster) {
        let deferred1_0;
        let deferred1_1;
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            _assertClass(roster, RosterPin);
            wasm.joinrequest_operation(retptr, this.__wbg_ptr, roster.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            deferred1_0 = r0;
            deferred1_1 = r1;
            return getStringFromWasm0(r0, r1);
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
            wasm.__wbindgen_export4(deferred1_0, deferred1_1, 1);
        }
    }
    /**
     * The uid of a user install, or `undefined`.
     * @returns {number | undefined}
     */
    uid() {
        const ret = wasm.joinrequest_uid(this.__wbg_ptr);
        return ret === Number.MAX_SAFE_INTEGER ? undefined : ret;
    }
}
if (Symbol.dispose) JoinRequest.prototype[Symbol.dispose] = JoinRequest.prototype.free;

/**
 * Per-session X25519 key pair held inside the packet core with no private-key export.
 *
 * The private key lives only in memory for the current session and is cleared on drop by
 * `StaticSecret`. Call [`LocalKey::public_bytes`] to obtain the 32-byte public key for lease
 * requests and peer configuration.
 */
export class LocalKey {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        LocalKeyFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_localkey_free(ptr, 0);
    }
    /**
     * Generate a fresh per-session X25519 key pair using the browser's CSPRNG.
     *
     * # Errors
     * Throws a JavaScript error string if the browser has no Web Crypto random source.
     */
    constructor() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.localkey_generate(retptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            if (r2) {
                throw takeFromExternrefTable0(r1);
            }
            this.__wbg_ptr = r0;
            LocalKeyFinalization.register(this, this.__wbg_ptr, this);
            return this;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * Create a [`BrowserPeer`] for the node of a completed post-quantum `handshake`.
     *
     * The node key, host and preshared key all come from the handshake, so JavaScript cannot
     * pair a verified exchange with a different node key.
     *
     * # Errors
     * Returns a JavaScript error string if the handshake has not completed or an address slice
     * has the wrong length.
     * @param {PqHandshake} handshake
     * @param {Uint8Array | number[]} local_ipv4
     * @param {Uint8Array | number[]} remote_ipv4
     * @returns {BrowserPeer}
     */
    peer(handshake, local_ipv4, remote_ipv4) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            _assertClass(handshake, PqHandshake);
            let ptr0, len0, ptr1, len1;
            try {
                ptr0 = passArray8ToWasm0(local_ipv4, wasm.__wbindgen_export5);
                len0 = WASM_VECTOR_LEN;
                ptr1 = passArray8ToWasm0(remote_ipv4, wasm.__wbindgen_export5);
                len1 = WASM_VECTOR_LEN;
            } catch (e) {
                if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
                if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
                throw e;
            }
            wasm.localkey_peer(retptr, this.__wbg_ptr, handshake.__wbg_ptr, ptr0, len0, ptr1, len1);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            if (r2) {
                throw takeFromExternrefTable0(r1);
            }
            return BrowserPeer.__wrap(r0);
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * Return the 32-byte X25519 public key to send to the server when requesting a relay lease.
     * @returns {Uint8Array}
     */
    public_bytes() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.localkey_public_bytes(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
}
if (Symbol.dispose) LocalKey.prototype[Symbol.dispose] = LocalKey.prototype.free;

/**
 * One browser attempt of the post-quantum exchange, a thin wrapper over [`Initiator`].
 *
 * Create it after relay admission, send [`PqHandshake::hello`]'s fragments on the link, feed
 * each incoming fragment to [`PqHandshake::receive`] until it returns `true`, then call
 * [`super::LocalKey::peer`].
 */
export class PqHandshake {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        PqHandshakeFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_pqhandshake_free(ptr, 0);
    }
    /**
     * Return the hello as length-prefixed relay datagrams (`[u16 BE len][datagram]...`).
     *
     * # Errors
     * Returns a JavaScript error string if the key does not fit a message.
     * @returns {Uint8Array}
     */
    hello() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.pqhandshake_hello(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            var r3 = getDataViewMemory0().getInt32(retptr + 4 * 3, true);
            if (r3) {
                throw takeFromExternrefTable0(r2);
            }
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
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
     * @param {Uint8Array | number[]} node_host_id
     * @param {Uint8Array | number[]} node_identity
     * @param {Uint8Array | number[]} browser_wg
     * @param {Uint8Array | number[]} node_wg
     * @param {Uint8Array | number[]} lease_target_host_id
     * @param {Uint8Array | number[]} pair_token
     */
    constructor(node_host_id, node_identity, browser_wg, node_wg, lease_target_host_id, pair_token) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, ptr5, len5;
            try {
                ptr0 = passArray8ToWasm0(node_host_id, wasm.__wbindgen_export5);
                len0 = WASM_VECTOR_LEN;
                ptr1 = passArray8ToWasm0(node_identity, wasm.__wbindgen_export5);
                len1 = WASM_VECTOR_LEN;
                ptr2 = passArray8ToWasm0(browser_wg, wasm.__wbindgen_export5);
                len2 = WASM_VECTOR_LEN;
                ptr3 = passArray8ToWasm0(node_wg, wasm.__wbindgen_export5);
                len3 = WASM_VECTOR_LEN;
                ptr4 = passArray8ToWasm0(lease_target_host_id, wasm.__wbindgen_export5);
                len4 = WASM_VECTOR_LEN;
                ptr5 = passArray8ToWasm0(pair_token, wasm.__wbindgen_export5);
                len5 = WASM_VECTOR_LEN;
            } catch (e) {
                if (ptr5) { wasm.__wbindgen_export4(ptr5, len5 * 1, 1); }
                if (ptr4) { wasm.__wbindgen_export4(ptr4, len4 * 1, 1); }
                if (ptr3) { wasm.__wbindgen_export4(ptr3, len3 * 1, 1); }
                if (ptr2) { wasm.__wbindgen_export4(ptr2, len2 * 1, 1); }
                if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
                if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
                throw e;
            }
            wasm.pqhandshake_new(retptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, ptr5, len5);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            if (r2) {
                throw takeFromExternrefTable0(r1);
            }
            this.__wbg_ptr = r0;
            PqHandshakeFinalization.register(this, this.__wbg_ptr, this);
            return this;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * Feed one reply fragment; return `true` once the reply verified and the key exists.
     *
     * # Errors
     * Returns a JavaScript error string on a malformed fragment, a refused node proof, or a
     * KEM failure. The attempt is then over.
     * @param {Uint8Array | number[]} datagram
     * @returns {boolean}
     */
    receive(datagram) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            const ptr0 = passArray8ToWasm0(datagram, wasm.__wbindgen_export5);
            const len0 = WASM_VECTOR_LEN;
            wasm.pqhandshake_receive(retptr, this.__wbg_ptr, ptr0, len0);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            if (r2) {
                throw takeFromExternrefTable0(r1);
            }
            return r0 !== 0;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
}
if (Symbol.dispose) PqHandshake.prototype[Symbol.dispose] = PqHandshake.prototype.free;

/**
 * A roster the tab verified; see [`TabRoster`].
 */
export class RosterPin {
    __destroy_into_raw() {
        const ptr = this.__wbg_ptr;
        this.__wbg_ptr = 0;
        RosterPinFinalization.unregister(this);
        return ptr;
    }
    free() {
        const ptr = this.__destroy_into_raw();
        wasm.__wbg_rosterpin_free(ptr, 0);
    }
    /**
     * The anchor bytes to save and seal now.
     * @returns {Uint8Array}
     */
    anchor() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.rosterpin_anchor(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * The checkpoint bytes for the browser's saved copy.
     * @returns {Uint8Array}
     */
    checkpoint() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.rosterpin_checkpoint(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * The verified generation (a roster has far fewer than 2^53 generations).
     * @returns {number}
     */
    generation() {
        const ret = wasm.rosterpin_generation(this.__wbg_ptr);
        return ret;
    }
    /**
     * The genesis digest (64 bytes) this roster was verified against.
     * @returns {Uint8Array}
     */
    genesis_digest() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.rosterpin_genesis_digest(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * The head digest (64 bytes) at `generation`, or `undefined` when this open did not
     * verify that generation; see [`TabRoster::head_at`]. `generation` is exact (a
     * `BigInt`), since it comes from an anchor record.
     * @param {bigint} generation
     * @returns {Uint8Array | undefined}
     */
    head_at(generation) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.rosterpin_head_at(retptr, this.__wbg_ptr, generation);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            let v1;
            if (r0 !== 0) {
                v1 = getArrayU8FromWasm0(r0, r1).slice();
                wasm.__wbindgen_export4(r0, r1 * 1, 1);
            }
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * Verify a roster; see [`TabRoster::open`]. `saved_anchor`, `saved_checkpoint` and
     * `saved_pin` come together or not at all, and `changes` is `[u32 BE length][change]...`.
     * `seen_pin` is the pin of a copy saved under older roster rules, given only without a
     * saved copy: the replay must then reach its head ([`TabRoster::open_reaching`]).
     *
     * # Errors
     * A `kind: detail` string (see the module docs).
     * @param {Uint8Array | number[]} anchor
     * @param {Uint8Array | number[] | null | undefined} saved_anchor
     * @param {Uint8Array | number[] | null | undefined} saved_checkpoint
     * @param {Uint8Array | number[] | null | undefined} saved_pin
     * @param {Uint8Array | number[] | null | undefined} genesis
     * @param {Uint8Array | number[]} changes
     * @param {Uint8Array | number[] | null} [seen_pin]
     */
    constructor(anchor, saved_anchor, saved_checkpoint, saved_pin, genesis, changes, seen_pin) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, ptr5, len5, ptr6, len6;
            try {
                ptr0 = passArray8ToWasm0(anchor, wasm.__wbindgen_export5);
                len0 = WASM_VECTOR_LEN;
                ptr1 = isLikeNone(saved_anchor) ? 0 : passArray8ToWasm0(saved_anchor, wasm.__wbindgen_export5);
                len1 = WASM_VECTOR_LEN;
                ptr2 = isLikeNone(saved_checkpoint) ? 0 : passArray8ToWasm0(saved_checkpoint, wasm.__wbindgen_export5);
                len2 = WASM_VECTOR_LEN;
                ptr3 = isLikeNone(saved_pin) ? 0 : passArray8ToWasm0(saved_pin, wasm.__wbindgen_export5);
                len3 = WASM_VECTOR_LEN;
                ptr4 = isLikeNone(genesis) ? 0 : passArray8ToWasm0(genesis, wasm.__wbindgen_export5);
                len4 = WASM_VECTOR_LEN;
                ptr5 = passArray8ToWasm0(changes, wasm.__wbindgen_export5);
                len5 = WASM_VECTOR_LEN;
                ptr6 = isLikeNone(seen_pin) ? 0 : passArray8ToWasm0(seen_pin, wasm.__wbindgen_export5);
                len6 = WASM_VECTOR_LEN;
            } catch (e) {
                if (ptr6) { wasm.__wbindgen_export4(ptr6, len6 * 1, 1); }
                if (ptr5) { wasm.__wbindgen_export4(ptr5, len5 * 1, 1); }
                if (ptr4) { wasm.__wbindgen_export4(ptr4, len4 * 1, 1); }
                if (ptr3) { wasm.__wbindgen_export4(ptr3, len3 * 1, 1); }
                if (ptr2) { wasm.__wbindgen_export4(ptr2, len2 * 1, 1); }
                if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
                if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
                throw e;
            }
            wasm.rosterpin_new(retptr, ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3, ptr4, len4, ptr5, len5, ptr6, len6);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
            if (r2) {
                throw takeFromExternrefTable0(r1);
            }
            this.__wbg_ptr = r0;
            RosterPinFinalization.register(this, this.__wbg_ptr, this);
            return this;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * The composite identity key the roster lists for the 16-byte `host_id`, or
     * `undefined` when the host is not a roster member.
     * @param {Uint8Array | number[]} host_id
     * @returns {Uint8Array | undefined}
     */
    node_identity(host_id) {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            const ptr0 = passArray8ToWasm0(host_id, wasm.__wbindgen_export5);
            const len0 = WASM_VECTOR_LEN;
            wasm.rosterpin_node_identity(retptr, this.__wbg_ptr, ptr0, len0);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            let v2;
            if (r0 !== 0) {
                v2 = getArrayU8FromWasm0(r0, r1).slice();
                wasm.__wbindgen_export4(r0, r1 * 1, 1);
            }
            return v2;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
    /**
     * The pin bytes for the browser's saved copy.
     * @returns {Uint8Array}
     */
    pin() {
        try {
            const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
            wasm.rosterpin_pin(retptr, this.__wbg_ptr);
            var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
            var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
            var v1 = getArrayU8FromWasm0(r0, r1).slice();
            wasm.__wbindgen_export4(r0, r1 * 1, 1);
            return v1;
        } finally {
            wasm.__wbindgen_add_to_stack_pointer(16);
        }
    }
}
if (Symbol.dispose) RosterPin.prototype[Symbol.dispose] = RosterPin.prototype.free;

/**
 * Check the relayed answer; see [`super::verify_anchor_answer`].
 *
 * It returns nothing on success: the record is the answer's first 240
 * bytes, which the page already holds, and it reads the fields from its
 * own checked copy (`verifyFirstAnchorAnswer` and `readAnchorRecord`
 * in `packages/browser-peer/src/first-anchor.ts`). A class with one
 * getter per field cost a wasm-bindgen shim and a drop path each, about
 * 2 KB of the WASM (#897, D511 size caps).
 *
 * # Errors
 * The contract reason, or `input: ...`.
 * @param {Uint8Array | number[]} secret
 * @param {string} origin
 * @param {Uint8Array | number[]} answer
 */
export function checkFirstAnchorAnswer(secret, origin, answer) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
        let ptr0, len0, ptr1, len1, ptr2, len2;
        try {
            ptr0 = passArray8ToWasm0(secret, wasm.__wbindgen_export5);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(origin, wasm.__wbindgen_export5, wasm.__wbindgen_export6);
            len1 = WASM_VECTOR_LEN;
            ptr2 = passArray8ToWasm0(answer, wasm.__wbindgen_export5);
            len2 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr2) { wasm.__wbindgen_export4(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
            throw e;
        }
        wasm.checkFirstAnchorAnswer(retptr, ptr0, len0, ptr1, len1, ptr2, len2);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        if (r1) {
            throw takeFromExternrefTable0(r0);
        }
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}

/**
 * §3's checks on the link's origin and code; see
 * [`infraternal_roster::anchor_record::check_link_parts`]. The page
 * writes the link text itself (`formatFirstAnchorLink` in
 * `packages/browser-peer/src/first-anchor.ts`): formatting it here put
 * the base64 engine and the string building in the WASM, about 5 KB
 * (#897, D511 size caps). The secret never enters the WASM for this.
 *
 * # Errors
 * `link_shape`.
 * @param {string} origin
 * @param {string} code
 */
export function checkFirstAnchorLinkParts(origin, code) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(origin, wasm.__wbindgen_export5, wasm.__wbindgen_export6);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(code, wasm.__wbindgen_export5, wasm.__wbindgen_export6);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
            throw e;
        }
        wasm.checkFirstAnchorLinkParts(retptr, ptr0, len0, ptr1, len1);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        if (r1) {
            throw takeFromExternrefTable0(r0);
        }
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}

/**
 * §6 check 1: both IDs follow the identifier rule; see
 * [`infraternal_roster::anchor_record::check_aad_ids`]. The page then
 * writes the AAD bytes itself (`pairAad` in
 * `packages/browser-peer/src/pair-open.ts`): building and returning
 * them here cost a `Vec` and its hand-off shim (#897, D511 size caps).
 *
 * # Errors
 * `aad_id`.
 * @param {string} user_id
 * @param {string} request_id
 */
export function checkPairIds(user_id, request_id) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
        let ptr0, len0, ptr1, len1;
        try {
            ptr0 = passStringToWasm0(user_id, wasm.__wbindgen_export5, wasm.__wbindgen_export6);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passStringToWasm0(request_id, wasm.__wbindgen_export5, wasm.__wbindgen_export6);
            len1 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
            throw e;
        }
        wasm.checkPairIds(retptr, ptr0, len0, ptr1, len1);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        if (r1) {
            throw takeFromExternrefTable0(r0);
        }
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}

/**
 * Check the plaintext the page's AES-GCM opened; see
 * [`super::check_pair_floor`]. `stored_generation` and
 * `stored_digest` come together or not at all.
 *
 * It returns only whether the received passkey floor replaces the
 * stored one. The page reads the fields from the plaintext it just had
 * accepted (`readPairPayload` in `packages/browser-peer/src/pair-open.ts`,
 * called by `openPairSeal` in the same turn). A class with one getter per
 * field cost a wasm-bindgen shim and a drop path each, about 2 KB of the
 * WASM (#897, D511 size caps).
 *
 * # Errors
 * The contract reason, or `input: ...`.
 * @param {Uint8Array | number[]} plaintext
 * @param {Uint8Array | number[]} nonce
 * @param {Uint8Array | number[]} passkey_digest
 * @param {bigint | null} [stored_generation]
 * @param {Uint8Array | number[] | null} [stored_digest]
 * @returns {boolean}
 */
export function checkPairPlaintext(plaintext, nonce, passkey_digest, stored_generation, stored_digest) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
        const val5 = BigInt.asIntN(64, (isLikeNone(stored_generation) ? BigInt(0) : stored_generation));
        let ptr0, len0, ptr1, len1, ptr2, len2, ptr3, len3;
        try {
            ptr0 = passArray8ToWasm0(plaintext, wasm.__wbindgen_export5);
            len0 = WASM_VECTOR_LEN;
            ptr1 = passArray8ToWasm0(nonce, wasm.__wbindgen_export5);
            len1 = WASM_VECTOR_LEN;
            ptr2 = passArray8ToWasm0(passkey_digest, wasm.__wbindgen_export5);
            len2 = WASM_VECTOR_LEN;
            ptr3 = isLikeNone(stored_digest) ? 0 : passArray8ToWasm0(stored_digest, wasm.__wbindgen_export5);
            len3 = WASM_VECTOR_LEN;
        } catch (e) {
            if (ptr3) { wasm.__wbindgen_export4(ptr3, len3 * 1, 1); }
            if (ptr2) { wasm.__wbindgen_export4(ptr2, len2 * 1, 1); }
            if (ptr1) { wasm.__wbindgen_export4(ptr1, len1 * 1, 1); }
            if (ptr0) { wasm.__wbindgen_export4(ptr0, len0 * 1, 1); }
            throw e;
        }
        wasm.checkPairPlaintext(retptr, ptr0, len0, ptr1, len1, ptr2, len2, !isLikeNone(stored_generation), val5, ptr3, len3);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        var r2 = getDataViewMemory0().getInt32(retptr + 4 * 2, true);
        if (r2) {
            throw takeFromExternrefTable0(r1);
        }
        return r0 !== 0;
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}

/**
 * Check the sealed bytes' length before any crypto; see
 * [`super::check_sealed_length`].
 *
 * It reads the length off the caller's own `Uint8Array` instead of
 * taking `&[u8]`: wasm-bindgen copies a byte argument into WASM memory,
 * so an oversize blob would be copied, and the heap grown for good,
 * before it was refused. §6 check 2 runs before any buffer is reserved.
 * The one wrap left, from `u32`, needs a buffer over 4 GiB.
 *
 * # Errors
 * `sealed_length`.
 * @param {Uint8Array} sealed
 */
export function checkSealedLength(sealed) {
    try {
        const retptr = wasm.__wbindgen_add_to_stack_pointer(-16) >>> 0;
        wasm.checkSealedLength(retptr, sealed);
        var r0 = getDataViewMemory0().getInt32(retptr + 4 * 0, true);
        var r1 = getDataViewMemory0().getInt32(retptr + 4 * 1, true);
        if (r1) {
            throw takeFromExternrefTable0(r0);
        }
    } finally {
        wasm.__wbindgen_add_to_stack_pointer(16);
    }
}
function __wbg_get_imports() {
    const import0 = {
        __proto__: null,
        __wbg___wbindgen_copy_to_typed_array_680b191e71920dc1: function(arg0, arg1, arg2) {
            new Uint8Array(arg2.buffer, arg2.byteOffset, arg2.byteLength).set(getArrayU8FromWasm0(arg0, arg1));
        },
        __wbg___wbindgen_is_undefined_be5b34249ff1fc15: function(arg0) {
            const ret = arg0 === undefined;
            return ret;
        },
        __wbg___wbindgen_throw_4c88d8bf264fd984: function(arg0, arg1) {
            throw new Error(getStringFromWasm0(arg0, arg1));
        },
        __wbg_byteLength_db16cca696365636: function(arg0) {
            const ret = arg0.byteLength;
            return ret;
        },
        __wbg_getRandomValues_8b6f1f663e6f188d: function() { return handleError(function (arg0, arg1) {
            globalThis.crypto.getRandomValues(getArrayU8FromWasm0(arg0, arg1));
        }, arguments); },
        __wbg_now_463ac581d2fc7ea3: function() {
            const ret = Date.now();
            return ret;
        },
        __wbg_now_e7c6795a7f81e10f: function(arg0) {
            const ret = arg0.now();
            return ret;
        },
        __wbg_performance_7e4e4494fdc9d07a: function(arg0) {
            const ret = arg0.performance;
            return ret;
        },
        __wbg_static_accessor_GLOBAL_THIS_003ee833af9699fc: function() {
            const ret = typeof globalThis === 'undefined' ? undefined : globalThis;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_GLOBAL_e4293fb22cbe77da: function() {
            const ret = typeof global === 'undefined' ? undefined : global;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_SELF_53bb20457401453d: function() {
            const ret = typeof self === 'undefined' ? undefined : self;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbg_static_accessor_WINDOW_b5e0810bfecb7feb: function() {
            const ret = typeof window === 'undefined' ? undefined : window;
            return isLikeNone(ret) ? 0 : addToExternrefTable0(ret);
        },
        __wbindgen_generic_0000000000000001: function(arg0, arg1) {
            // Cast intrinsic for `Ref(String) -> Externref`.
            const ret = getStringFromWasm0(arg0, arg1);
            return ret;
        },
        __wbindgen_init_externref_table: function() {
            const table = wasm.__wbindgen_externrefs;
            table.set(0, undefined);
            table.set(1024, undefined);
            table.set(1025, null);
            table.set(1026, true);
            table.set(1027, false);
        },
    };
    return {
        __proto__: null,
        "./infraternal_browser_peer_bg.js": import0,
    };
}

const BrowserPeerFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_browserpeer_free(ptr, 1));
const JoinRequestFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_joinrequest_free(ptr, 1));
const LocalKeyFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_localkey_free(ptr, 1));
const PqHandshakeFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_pqhandshake_free(ptr, 1));
const RosterPinFinalization = (typeof FinalizationRegistry === 'undefined')
    ? { register: () => {}, unregister: () => {} }
    : new FinalizationRegistry(ptr => wasm.__wbg_rosterpin_free(ptr, 1));

function addToExternrefTable0(obj) {
    const idx = wasm.__wbindgen_export2();
    wasm.__wbindgen_externrefs.set(idx, obj);
    return idx;
}

function _assertClass(instance, klass) {
    if (!(instance instanceof klass)) {
        throw new Error(`expected instance of ${klass.name}`);
    }
}

function getArrayU8FromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return getUint8ArrayMemory0().subarray(ptr / 1, ptr / 1 + len);
}

let cachedDataViewMemory0 = null;
function getDataViewMemory0() {
    if (cachedDataViewMemory0 === null || cachedDataViewMemory0.buffer.detached === true || (cachedDataViewMemory0.buffer.detached === undefined && cachedDataViewMemory0.buffer !== wasm.memory.buffer)) {
        cachedDataViewMemory0 = new DataView(wasm.memory.buffer);
    }
    return cachedDataViewMemory0;
}

function getStringFromWasm0(ptr, len) {
    ptr = ptr >>> 0;
    return decodeText(getUint8ArrayMemory0().subarray(ptr, ptr + len));
}

let cachedUint8ArrayMemory0 = null;
function getUint8ArrayMemory0() {
    if (cachedUint8ArrayMemory0 === null || cachedUint8ArrayMemory0.byteLength === 0) {
        cachedUint8ArrayMemory0 = new Uint8Array(wasm.memory.buffer);
    }
    return cachedUint8ArrayMemory0;
}

function handleError(f, args) {
    try {
        return f.apply(this, args);
    } catch (e) {
        const idx = addToExternrefTable0(e);
        wasm.__wbindgen_export(idx);
    }
}

function isLikeNone(x) {
    return x === undefined || x === null;
}

function passArray8ToWasm0(arg, malloc) {
    const ptr = malloc(arg.length * 1, 1) >>> 0;
    getUint8ArrayMemory0().set(arg, ptr / 1);
    WASM_VECTOR_LEN = arg.length;
    return ptr;
}

function passStringToWasm0(arg, malloc, realloc) {
    if (realloc === undefined) {
        const buf = cachedTextEncoder.encode(arg);
        const ptr = malloc(buf.length, 1) >>> 0;
        getUint8ArrayMemory0().subarray(ptr, ptr + buf.length).set(buf);
        WASM_VECTOR_LEN = buf.length;
        return ptr;
    }

    let len = arg.length;
    let ptr = malloc(len, 1) >>> 0;

    const mem = getUint8ArrayMemory0();

    let offset = 0;

    for (; offset < len; offset++) {
        const code = arg.charCodeAt(offset);
        if (code > 0x7F) break;
        mem[ptr + offset] = code;
    }
    if (offset !== len) {
        if (offset !== 0) {
            arg = arg.slice(offset);
        }
        ptr = realloc(ptr, len, len = offset + arg.length * 3, 1) >>> 0;
        const view = getUint8ArrayMemory0().subarray(ptr + offset, ptr + len);
        const ret = cachedTextEncoder.encodeInto(arg, view);

        offset += ret.written;
        ptr = realloc(ptr, len, offset, 1) >>> 0;
    }

    WASM_VECTOR_LEN = offset;
    return ptr;
}

function takeFromExternrefTable0(idx) {
    const value = wasm.__wbindgen_externrefs.get(idx);
    wasm.__wbindgen_export3(idx);
    return value;
}

let cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
cachedTextDecoder.decode();
const MAX_SAFARI_DECODE_BYTES = 2146435072;
let numBytesDecoded = 0;
function decodeText(bytes) {
    numBytesDecoded += bytes.length;
    if (numBytesDecoded >= MAX_SAFARI_DECODE_BYTES) {
        cachedTextDecoder = new TextDecoder('utf-8', { ignoreBOM: true });
        cachedTextDecoder.decode();
        numBytesDecoded = bytes.length;
    }
    return cachedTextDecoder.decode(bytes);
}

const cachedTextEncoder = new TextEncoder();

if (!('encodeInto' in cachedTextEncoder)) {
    cachedTextEncoder.encodeInto = function (arg, view) {
        const buf = cachedTextEncoder.encode(arg);
        view.set(buf);
        return {
            read: arg.length,
            written: buf.length
        };
    };
}

let WASM_VECTOR_LEN = 0;

let wasmModule, wasmInstance, wasm;
function __wbg_finalize_init(instance, module) {
    wasmInstance = instance;
    wasm = instance.exports;
    wasmModule = module;
    cachedDataViewMemory0 = null;
    cachedUint8ArrayMemory0 = null;
    wasm.__wbindgen_start();
    return wasm;
}

async function __wbg_load(module, imports) {
    if (typeof Response === 'function' && module instanceof Response) {
        if (!module.ok) {
            throw new Error(`failed to fetch Wasm: ${module.status} ${module.statusText} fetching '${module.url}'`);
        }

        if (typeof WebAssembly.instantiateStreaming === 'function') {
            try {
                return await WebAssembly.instantiateStreaming(module, imports);
            } catch (e) {
                const validResponse = expectedResponseType(module.type);

                if (validResponse && module.headers.get('Content-Type') !== 'application/wasm') {
                    console.warn("`WebAssembly.instantiateStreaming` failed because your server does not serve Wasm with `application/wasm` MIME type. Falling back to `WebAssembly.instantiate` which is slower. Original error:\n", e);

                } else { throw e; }
            }
        }

        const bytes = await module.arrayBuffer();
        return await WebAssembly.instantiate(bytes, imports);
    } else {
        const instance = await WebAssembly.instantiate(module, imports);

        if (instance instanceof WebAssembly.Instance) {
            return { instance, module };
        } else {
            return instance;
        }
    }

    function expectedResponseType(type) {
        switch (type) {
            case 'basic': case 'cors': case 'default': return true;
        }
        return false;
    }
}

function initSync(module) {
    if (wasm !== undefined) return wasm;


    if (module !== undefined) {
        if (Object.getPrototypeOf(module) === Object.prototype) {
            ({module} = module)
        } else {
            console.warn('using deprecated parameters for `initSync()`; pass a single object instead')
        }
    }

    const imports = __wbg_get_imports();
    if (!(module instanceof WebAssembly.Module)) {
        module = new WebAssembly.Module(module);
    }
    const instance = new WebAssembly.Instance(module, imports);
    return __wbg_finalize_init(instance, module);
}

let __wbg_init_promise;
async function __wbg_init(module_or_path) {
    if (wasm !== undefined) return wasm;
    if (__wbg_init_promise === undefined) {
        __wbg_init_promise = __wbg_init_once(module_or_path);
        __wbg_init_promise.catch(() => { __wbg_init_promise = undefined; });
    }
    return __wbg_init_promise;
}

async function __wbg_init_once(module_or_path) {

    if (module_or_path !== undefined) {
        if (Object.getPrototypeOf(module_or_path) === Object.prototype) {
            ({module_or_path} = module_or_path)
        } else {
            console.warn('using deprecated parameters for the initialization function; pass a single object instead')
        }
    }

    if (module_or_path === undefined) {
        module_or_path = new URL('infraternal_browser_peer_bg.wasm', import.meta.url);
    }
    const imports = __wbg_get_imports();

    if (typeof module_or_path === 'string' || (typeof Request === 'function' && module_or_path instanceof Request) || (typeof URL === 'function' && module_or_path instanceof URL)) {
        module_or_path = fetch(module_or_path);
    }

    const { instance, module } = await __wbg_load(await module_or_path, imports);

    return __wbg_finalize_init(instance, module);
}

export { initSync, __wbg_init as default };
