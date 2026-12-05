/**
 * Loads the built browser module in Node and runs QR unlocks through it, as the
 * "browser core" gate row (#609). It fails if the module does not load, asks the
 * page for anything beyond its own loader, the exchange misbehaves, or a key or
 * the QR secret is left in the module's memory after the session is locked and
 * freed.
 *
 * Usage: node exchange.mjs <out-dir of scripts/build-secrets-wasm>
 */

import { createCipheriv, createDecipheriv, createECDH, createHash, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

/** The build's output folder. */
const out = resolve(process.argv[2]);
/** The one module the browser module may import from: its generated loader. */
const LOADER = "./infraternal_secrets_wasm_bg.js";
/** The account both sessions belong to. */
const ACCOUNT = "0195c0a0-1111-7000-8000-000000000001";
/** The origin the code is made for; nothing is sent to it. */
const ORIGIN = "https://infraternal.example";

/** Fails the run unless `condition` holds. */
const expect = (condition, what) => {
    if (!condition) throw new Error(`check failed: ${what}`);
};
/** Fails the run unless `call` throws. */
const refused = (call, what) => {
    try {
        call();
    } catch {
        return;
    }
    throw new Error(`accepted: ${what}`);
};
/** Canonical unpadded base64url, as every message uses. */
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");
/** Current time in whole Unix seconds. */
const now = () => Math.floor(Date.now() / 1000);

/** The module's bytes, compiled once to read what it imports. */
const bytes = readFileSync(join(out, "infraternal_secrets_wasm_bg.wasm"));
for (const entry of WebAssembly.Module.imports(new WebAssembly.Module(bytes))) {
    expect(entry.module === LOADER && entry.name.startsWith("__w"), `import ${entry.module} ${entry.name}`);
}
/** The generated loader and its session class. */
const loader = await import(pathToFileURL(join(out, "infraternal_secrets_wasm.js")).href);
const { memory } = await loader.default({ module_or_path: bytes });
const { Session, approvalDigest } = loader;

/** AES-256-GCM, returning the ciphertext followed by its tag. */
function seal(key, nonce, aad, plaintext) {
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(aad));
    return Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()]);
}

/**
 * The account's passkey wrap of `accountKey`, as contracts/keywrap.md makes it,
 * with the wrapping key an observer of the module's memory would look for.
 */
function passkeyWrap(prf, accountKey = randomBytes(32)) {
    const info = `infraternal/keywrap/v1|${ACCOUNT}|passkey`;
    const salt = randomBytes(32);
    const nonce = randomBytes(12);
    const key = Buffer.from(hkdfSync("sha256", prf, salt, info, 32));
    const wrap = JSON.stringify({ salt: b64(salt), nonce: b64(nonce), ciphertext: b64(seal(key, nonce, info, accountKey)) });
    return { wrap, wrappingKey: key };
}

/** One exchange up to the approval; the caller finishes or damages it. */
function approved() {
    const prf = randomBytes(32);
    const laptop = new Session(ACCOUNT, "laptop");
    const phone = new Session(ACCOUNT, "phone");
    phone.unlockWithPasskey(Uint8Array.from(prf), passkeyWrap(prf).wrap);
    const start = JSON.parse(laptop.startQrUnlock("Firefox on Linux", now()));
    const record = JSON.stringify({
        ...start,
        account_id: ACCOUNT,
        device_id: "laptop",
        source_address: "192.0.2.7",
        created_at: now(),
        expires_at: now() + 60,
    });
    laptop.acceptQrRecord(record);
    const code = laptop.qrUnlockText(ORIGIN);
    expect(phone.scanQr(code, ORIGIN) === start.request_id, "the phone reads the request ID");
    phone.reviewQr(record, now());
    const approval = JSON.parse(phone.approveQr(now()));
    const fields = ["request_id", "public_key", "nonce", "ciphertext"].map((name) => `${approval[name]}|`).join("");
    const digest = b64(createHash("sha256").update("infraternal/secrets/qr/v1/approval\0").update(fields).digest());
    expect(approvalDigest(JSON.stringify(approval)) === digest, "the approval digest is the contract's");
    const answer = { ...approval, approver_device_id: "phone", expires_at: JSON.parse(record).expires_at };
    expect(!JSON.stringify([start, record, approval]).includes(code.split("&s=")[1]), "no message holds the QR secret");
    return { laptop, phone, code, record, answer };
}

{
    const { laptop, phone, answer } = approved();
    expect(laptop.lockState() === "waiting", "the new device waits");
    laptop.finishQrUnlock(JSON.stringify(answer), now());
    expect(laptop.lockState() === "unlocked", "the exchange unlocks the new device");
    laptop.free();
    phone.free();
}
{
    const { laptop, answer } = approved();
    // A page that passes no time must not lose the deadline.
    refused(() => laptop.finishQrUnlock(JSON.stringify(answer), undefined), "an answer without a time");
    laptop.free();
}
{
    const { laptop, answer } = approved();
    refused(() => laptop.finishQrUnlock(JSON.stringify({ ...answer, expires_at: answer.expires_at + 1 }), now()), "a changed answer");
    expect(laptop.lockState() === "no-passkey-key", "a changed answer leaves it locked");
}
{
    const fresh = new Session(ACCOUNT, "laptop");
    fresh.cancel();
    expect(fresh.lockState() === "awaiting-passkey", "cancel changes nothing when nothing waits");
    fresh.free();
}
for (const reply of ["acceptQrRecord", "finishQrUnlock"]) {
    const { laptop, answer } = approved();
    refused(() => laptop[reply]("not json", now()), `a malformed ${reply}`);
    expect(laptop.lockState() === "no-passkey-key", `a malformed ${reply} ends the request`);
    refused(() => laptop.finishQrUnlock(JSON.stringify(answer), now()), "an answer after the request ended");
    laptop.free();
}
{
    const { code, record } = approved();
    const stranger = new Session(ACCOUNT, "tablet");
    refused(() => stranger.scanQr(code, "https://other.example"), "a code of another server");
    stranger.scanQr(code, ORIGIN);
    refused(() => stranger.reviewQr(record, now()), "a review from a locked phone");
    refused(() => stranger.unlockWithPasskey(randomBytes(31), "{}"), "a short passkey output");
}

// What is left in the module's memory once a session is locked and freed. Node
// plays the other device, so it knows every secret to look for.

/** The record the server would make of a start message. */
const recordOf = (start) => ({ ...start, account_id: ACCOUNT, device_id: "laptop", source_address: "192.0.2.7", created_at: now(), expires_at: now() + 60 });
/** The values both devices derive for one approval. */
function derived(shared, secret, newKey, phoneKey, requestId) {
    const info = `infraternal/secrets/qr/v1|vault-unlock|${ACCOUNT}|${requestId}|laptop|phone`;
    const salt = createHash("sha256").update(newKey).update(phoneKey).digest();
    const input = Buffer.concat([shared, secret]);
    const extracted = createHmac("sha256", salt).update(input).digest();
    const sealingKey = Buffer.from(hkdfSync("sha256", input, salt, info, 32));
    return { info, extracted, sealingKey };
}
/**
 * Fails if any 8-byte piece of the named values occurs in the module's memory: a
 * copy partly overwritten, or split in two, still gives part of the secret away.
 */
function expectForgotten(when, secrets) {
    const held = Buffer.from(memory.buffer);
    const holds = (value) => Array.from({ length: Math.floor(value.length / 8) }, (_, i) => value.subarray(i * 8, i * 8 + 8)).some((piece) => held.indexOf(piece) !== -1);
    const found = Object.entries(secrets).filter(([, value]) => holds(value)).map(([name]) => name);
    expect(found.length === 0, `${when}: left in memory: ${found.join(", ")}`);
}

// The module is the unlocked phone; Node is the new device.
{
    const device = createECDH("prime256v1");
    const newKey = device.generateKeys();
    const requestId = b64(randomBytes(32));
    const secret = randomBytes(32);
    const hash = b64(createHash("sha256").update("infraternal/secrets/qr/v1/new-device-key\0").update(newKey).digest());
    const code = `${ORIGIN}/unlock#v=1&r=${requestId}&h=${hash}&s=${b64(secret)}`;
    const record = JSON.stringify(recordOf({ purpose: "vault-unlock", request_id: requestId, device_name: "Node", public_key: b64(newKey) }));
    const prf = randomBytes(32);
    const accountKey = randomBytes(32);
    const { wrap, wrappingKey } = passkeyWrap(prf, accountKey);
    const phone = new Session(ACCOUNT, "phone");
    phone.unlockWithPasskey(Uint8Array.from(prf), wrap);
    phone.scanQr(code, ORIGIN);
    phone.reviewQr(record, now());
    const approval = JSON.parse(phone.approveQr(now()));
    const shared = device.computeSecret(Buffer.from(approval.public_key, "base64url"));
    const { extracted, sealingKey } = derived(shared, secret, newKey, Buffer.from(approval.public_key, "base64url"), requestId);
    phone.lock();
    phone.free();
    expectForgotten("phone after lock and free", {
        "account key": accountKey,
        "passkey output": prf,
        "passkey wrapping key": wrappingKey,
        "QR secret": secret,
        "QR secret text": Buffer.from(b64(secret)),
        "shared secret": shared,
        "extracted key": extracted,
        "sealing key": sealingKey,
    });
}
// The module is the new device; Node is the phone.
{
    const laptop = new Session(ACCOUNT, "laptop");
    const record = recordOf(JSON.parse(laptop.startQrUnlock("Firefox on Linux", now())));
    laptop.acceptQrRecord(JSON.stringify(record));
    const code = laptop.qrUnlockText(ORIGIN);
    const secretText = code.split("&s=")[1];
    const secret = Buffer.from(secretText, "base64url");
    const newKey = Buffer.from(record.public_key, "base64url");
    const approver = createECDH("prime256v1");
    const phoneKey = approver.generateKeys();
    const shared = approver.computeSecret(newKey);
    const { info, extracted, sealingKey } = derived(shared, secret, newKey, phoneKey, record.request_id);
    const accountKey = randomBytes(32);
    const nonce = randomBytes(12);
    const answer = {
        request_id: record.request_id,
        approver_device_id: "phone",
        public_key: b64(phoneKey),
        nonce: b64(nonce),
        ciphertext: b64(seal(sealingKey, nonce, `${info}|${record.expires_at}`, accountKey)),
        expires_at: record.expires_at,
    };
    laptop.finishQrUnlock(JSON.stringify(answer), now());
    expect(laptop.lockState() === "unlocked", "a phone made in Node unlocks the module");
    laptop.lock();
    laptop.free();
    expectForgotten("new device after lock and free", {
        "account key": accountKey,
        "QR secret": secret,
        "QR secret text": Buffer.from(secretText),
        "shared secret": shared,
        "extracted key": extracted,
        "sealing key": sealingKey,
    });
}
// The recovery key's 32 bytes open the account's recovery wrap in the module,
// against a vector made outside the Rust core; Node is the new device that checks the key.
{
    const vector = JSON.parse(readFileSync(new URL("../../../../../contracts/vectors/secrets/recovery-wrap-v1.json", import.meta.url)));
    const recoveryKey = Buffer.from(vector.recovery_key_hex, "hex");
    const accountKey = Buffer.from(vector.account_key_hex, "hex");
    const wrappingKey = Buffer.from(vector.recovery.wrapping_key_hex, "hex");
    const recoveryWrap = JSON.stringify(vector.recovery.wrap);
    expect(vector.user_id === ACCOUNT, "the vector is for the test account");
    // Refused, and the session stays locked: another kind, another key, a short key, a damaged wrap.
    for (const [what, call] of [
        ["a passkey-kind wrap", (s) => s.unlockWithRecovery(Uint8Array.from(recoveryKey), JSON.stringify(vector.passkey.wrap))],
        ["another recovery key", (s) => s.unlockWithRecovery(Uint8Array.from(randomBytes(32)), recoveryWrap)],
        ["a 31-byte key", (s) => s.unlockWithRecovery(Uint8Array.from(recoveryKey.subarray(1)), recoveryWrap)],
        ["a damaged wrap", (s) => s.unlockWithRecovery(Uint8Array.from(recoveryKey), recoveryWrap.replace('"ciphertext":"t', '"ciphertext":"u'))],
    ]) {
        const stranger = new Session(ACCOUNT, "laptop");
        refused(() => call(stranger), what);
        expect(stranger.lockState() !== "unlocked", `${what} leaves the session locked`);
        stranger.free();
    }
    const other = new Session("0195c0a0-2222-7000-8000-000000000002", "laptop");
    refused(() => other.unlockWithRecovery(Uint8Array.from(recoveryKey), recoveryWrap), "a wrap of another account");
    other.free();
    // The opened key is the vector's: the module hands it to a new device by QR, and Node reads it.
    const device = createECDH("prime256v1");
    const newKey = device.generateKeys();
    const requestId = b64(randomBytes(32));
    const secret = randomBytes(32);
    const hash = b64(createHash("sha256").update("infraternal/secrets/qr/v1/new-device-key\0").update(newKey).digest());
    const code = `${ORIGIN}/unlock#v=1&r=${requestId}&h=${hash}&s=${b64(secret)}`;
    const record = JSON.stringify(recordOf({ purpose: "vault-unlock", request_id: requestId, device_name: "Node", public_key: b64(newKey) }));
    const phone = new Session(ACCOUNT, "phone");
    phone.unlockWithRecovery(Uint8Array.from(recoveryKey), recoveryWrap);
    expect(phone.lockState() === "unlocked", "the recovery key unlocks the module");
    phone.scanQr(code, ORIGIN);
    phone.reviewQr(record, now());
    const approval = JSON.parse(phone.approveQr(now()));
    const phoneKey = Buffer.from(approval.public_key, "base64url");
    const shared = device.computeSecret(phoneKey);
    const { info, extracted, sealingKey } = derived(shared, secret, newKey, phoneKey, requestId);
    const decipher = createDecipheriv("aes-256-gcm", sealingKey, Buffer.from(approval.nonce, "base64url"));
    decipher.setAAD(Buffer.from(`${info}|${JSON.parse(record).expires_at}`));
    const sealed = Buffer.from(approval.ciphertext, "base64url");
    decipher.setAuthTag(sealed.subarray(32));
    const opened = Buffer.concat([decipher.update(sealed.subarray(0, 32)), decipher.final()]);
    expect(opened.equals(accountKey), "the key the module opened from the recovery wrap is the vector's account key");
    phone.lock();
    phone.free();
    expectForgotten("recovery unlock after lock and free", {
        "account key": accountKey,
        "recovery key": recoveryKey,
        "recovery wrapping key": wrappingKey,
        "QR secret": secret,
        "shared secret": shared,
        "extracted key": extracted,
        "sealing key": sealingKey,
    });
}
console.log("browser core exchange: PASS");
