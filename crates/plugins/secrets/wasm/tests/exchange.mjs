/**
 * Loads the built browser module in Node and runs one QR unlock through it, as the
 * "browser core" gate row (#609). It fails if the module does not load, asks the
 * page for anything beyond its own loader, or the exchange misbehaves.
 *
 * Usage: node exchange.mjs <out-dir of scripts/build-secrets-wasm>
 */

import { createCipheriv, hkdfSync, randomBytes } from "node:crypto";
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
await loader.default({ module_or_path: bytes });
const { Session } = loader;

/** The account's passkey wrap of a fresh account key, as contracts/keywrap.md makes it. */
function passkeyWrap(prf) {
    const info = Buffer.from(`infraternal/keywrap/v1|${ACCOUNT}|passkey`);
    const salt = randomBytes(32);
    const nonce = randomBytes(12);
    const key = Buffer.from(hkdfSync("sha256", prf, salt, info, 32));
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(info);
    const sealed = Buffer.concat([cipher.update(randomBytes(32)), cipher.final(), cipher.getAuthTag()]);
    return JSON.stringify({ salt: b64(salt), nonce: b64(nonce), ciphertext: b64(sealed) });
}

/** One exchange up to the approval; the caller finishes or damages it. */
function approved() {
    const prf = randomBytes(32);
    const laptop = new Session(ACCOUNT, "laptop");
    const phone = new Session(ACCOUNT, "phone");
    phone.unlockWithPasskey(Uint8Array.from(prf), passkeyWrap(prf));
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
    refused(() => laptop.finishQrUnlock(JSON.stringify({ ...answer, expires_at: answer.expires_at + 1 }), now()), "a changed answer");
    expect(laptop.lockState() === "no-passkey-key", "a changed answer leaves it locked");
}
{
    const { code, record } = approved();
    const stranger = new Session(ACCOUNT, "tablet");
    refused(() => stranger.scanQr(code, "https://other.example"), "a code of another server");
    stranger.scanQr(code, ORIGIN);
    refused(() => stranger.reviewQr(record, now()), "a review from a locked phone");
    refused(() => stranger.unlockWithPasskey(randomBytes(31), "{}"), "a short passkey output");
}
console.log("browser core exchange: PASS");
