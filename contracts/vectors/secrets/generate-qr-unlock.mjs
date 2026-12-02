/**
 * Writes qr-unlock-v1.json, the test vector for QR unlock (contracts/secrets.md).
 * It builds every value with Node's own crypto, apart from the Rust core, so the
 * core's test checks the contract and not itself. All keys here are fixed test
 * values. Run: node contracts/vectors/secrets/generate-qr-unlock.mjs
 */

import { createCipheriv, createECDH, createHash, hkdfSync } from "node:crypto";
import { writeFileSync } from "node:fs";

/** Canonical unpadded base64url, as every message uses. */
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
/** Lowercase hex, for the values a test reads as raw bytes. */
const hex = (bytes) => Buffer.from(bytes).toString("hex");
/** A fixed test value: `length` copies of `byte`. */
const filled = (byte, length = 32) => Buffer.alloc(length, byte);
/** SHA-256 over the parts in order. */
const sha256 = (...parts) => parts.reduce((hash, part) => hash.update(part), createHash("sha256")).digest();

/** A P-256 party with a fixed test private key. */
const device = (privateKey) => {
    const ecdh = createECDH("prime256v1");
    ecdh.setPrivateKey(privateKey);
    return ecdh;
};

/** The device that shows the code. */
const newDevice = device(filled(0x11));
/** The phone that approves. */
const approver = device(filled(0x22));
/** The new device's uncompressed public key. */
const newDeviceKey = newDevice.getPublicKey();
/** The phone's uncompressed public key. */
const approverKey = approver.getPublicKey();
/** The ECDH result both sides compute. */
const sharedSecret = newDevice.computeSecret(approverKey);
if (!sharedSecret.equals(approver.computeSecret(newDeviceKey))) throw new Error("shared secrets differ");

/** The app's origin in the code. */
const origin = "https://infraternal.example:8443";
/** What the approval allows. */
const purpose = "vault-unlock";
/** The account of both devices. */
const accountId = "0195c0a0-1111-7000-8000-000000000001";
/** The new device. */
const deviceId = "device-laptop";
/** The approving device. */
const approverDeviceId = "device-phone";
/** The request. */
const requestId = filled(0x33);
/** The secret only the code carries. */
const qrSecret = filled(0x44);
/** The key being handed over. */
const accountKey = filled(0x55);
/** The AES-GCM nonce. */
const nonce = filled(0x66, 12);
/** The server's expiry of the request. */
const expiresAt = 1800000060;

/** The hash of the new device's key in the code. */
const keyHash = sha256(Buffer.from("infraternal/secrets/qr/v1/new-device-key\0"), newDeviceKey);
/** The text of the QR code. */
const qrText = `${origin}/unlock#v=1&r=${b64(requestId)}&h=${b64(keyHash)}&s=${b64(qrSecret)}`;
/** The key derivation context. */
const info = `infraternal/secrets/qr/v1|${purpose}|${accountId}|${b64(requestId)}|${deviceId}|${approverDeviceId}`;
/** The key derivation salt. */
const salt = sha256(newDeviceKey, approverKey);
/** The sealing key. */
const key = Buffer.from(hkdfSync("sha256", Buffer.concat([sharedSecret, qrSecret]), salt, info, 32));
/** The authenticated context of the sealed account key. */
const aad = `${info}|${expiresAt}`;
/** The sealing step. */
const cipher = createCipheriv("aes-256-gcm", key, nonce);
cipher.setAAD(Buffer.from(aad));
/** The sealed account key followed by its tag. */
const ciphertext = Buffer.concat([cipher.update(accountKey), cipher.final(), cipher.getAuthTag()]);

/** The digest of the approval a passkey tap is bound to. */
const approvalDigest = sha256(
    Buffer.from("infraternal/secrets/qr/v1/approval\0"),
    Buffer.from([b64(requestId), b64(approverKey), b64(nonce), b64(ciphertext)].map((field) => `${field}|`).join("")),
);

/** Everything the Rust test compares. */
const vector = {
    origin,
    purpose,
    account_id: accountId,
    device_id: deviceId,
    approver_device_id: approverDeviceId,
    expires_at: expiresAt,
    request_id: b64(requestId),
    qr_secret_hex: hex(qrSecret),
    new_device_private_key_hex: hex(filled(0x11)),
    new_device_public_key: b64(newDeviceKey),
    approver_private_key_hex: hex(filled(0x22)),
    approver_public_key: b64(approverKey),
    shared_secret_hex: hex(sharedSecret),
    new_device_key_hash: b64(keyHash),
    qr_text: qrText,
    key_info: info,
    salt_hex: hex(salt),
    sealing_key_hex: hex(key),
    aad,
    nonce: b64(nonce),
    account_key_hex: hex(accountKey),
    ciphertext: b64(ciphertext),
    approval_digest: b64(approvalDigest),
};

writeFileSync(new URL("./qr-unlock-v1.json", import.meta.url), `${JSON.stringify(vector, null, 2)}\n`);
