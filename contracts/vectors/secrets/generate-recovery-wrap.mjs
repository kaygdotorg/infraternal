/**
 * Writes recovery-wrap-v1.json, the test vector for unwrapping the account key
 * with the 32-byte recovery key (contracts/keywrap.md, kind `recovery`). It uses
 * Node's own crypto, apart from the Rust core, so the core's test checks the
 * contract and not itself. All keys here are fixed test values.
 * Run: node contracts/vectors/secrets/generate-recovery-wrap.mjs
 */

import { createCipheriv, hkdfSync } from "node:crypto";
import { writeFileSync } from "node:fs";

/** Canonical unpadded base64url, as every message uses. */
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
/** Lowercase hex, for the values a test reads as raw bytes. */
const hex = (bytes) => Buffer.from(bytes).toString("hex");
/** A fixed test value: `length` copies of `byte`. */
const filled = (byte, length = 32) => Buffer.alloc(length, byte);

/** The account the wrap belongs to. */
const userId = "0195c0a0-1111-7000-8000-000000000001";
/** The 32 bytes the recovery key is turned into (the wrapping input key material). */
const recoveryKey = filled(0x66);
/** The account key that is wrapped. */
const accountKey = filled(0x77);
/** The wrap's salt. */
const salt = filled(0x88);
/** The wrap's AES-GCM nonce. */
const nonce = filled(0x99, 12);

/** One wrap of the account key for `kind`, made the way contracts/keywrap.md says. */
function wrap(kind) {
    const info = `infraternal/keywrap/v1|${userId}|${kind}`;
    const wrappingKey = Buffer.from(hkdfSync("sha256", recoveryKey, salt, info, 32));
    const cipher = createCipheriv("aes-256-gcm", wrappingKey, nonce);
    cipher.setAAD(Buffer.from(info));
    const ciphertext = Buffer.concat([cipher.update(accountKey), cipher.final(), cipher.getAuthTag()]);
    return {
        info,
        wrapping_key_hex: hex(wrappingKey),
        wrap: { salt: b64(salt), nonce: b64(nonce), ciphertext: b64(ciphertext) },
    };
}

/** The whole vector file: the account, the keys, and the recovery and passkey wraps. */
const vector = {
    user_id: userId,
    recovery_key_hex: hex(recoveryKey),
    account_key_hex: hex(accountKey),
    recovery: wrap("recovery"),
    // The same key, salt and nonce under the other kind: it must not open as recovery.
    passkey: wrap("passkey"),
};
writeFileSync(new URL("./recovery-wrap-v1.json", import.meta.url), `${JSON.stringify(vector, null, 2)}\n`);
