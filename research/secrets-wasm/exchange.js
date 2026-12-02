/**
 * Runs QR unlock between two sessions of the WebAssembly core inside a page,
 * checks that it works and fails closed, and times every step (#609).
 */

import init, { Session } from "./wasm/infraternal_secrets_wasm.js";

/** The origin the code is made for; nothing is sent to it. */
const ORIGIN = "https://infraternal.example";
/** The account both sessions belong to. */
const ACCOUNT = "0195c0a0-1111-7000-8000-000000000001";
/** Canonical unpadded base64url, as every message uses. */
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
/** Fresh random bytes from the browser. */
const random = (length) => crypto.getRandomValues(new Uint8Array(length));
/** Current time in whole Unix seconds. */
const now = () => Math.floor(Date.now() / 1000);

/** The account's passkey wrap, made the way contracts/keywrap.md says, with WebCrypto. */
async function passkeyWrap(prf, accountKey) {
    const info = new TextEncoder().encode(`infraternal/keywrap/v1|${ACCOUNT}|passkey`);
    const salt = random(32);
    const nonce = random(12);
    const input = await crypto.subtle.importKey("raw", prf, "HKDF", false, ["deriveKey"]);
    const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info }, input, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: info }, key, accountKey);
    return JSON.stringify({ salt: b64(salt), nonce: b64(nonce), ciphertext: b64(sealed) });
}

/** Fails the run unless `condition` holds. */
const expect = (condition, what) => {
    if (!condition) throw new Error(`check failed: ${what}`);
};
/** Fails the run unless `call` throws. */
const throws = (call, what) => {
    try {
        call();
    } catch {
        return;
    }
    throw new Error(`accepted: ${what}`);
};

/** The driver calls this: checks first, then `iterations` timed exchanges. */
window.run = async (iterations) => {
    const totals = new Map();
    const timed = (step, call) => {
        const start = performance.now();
        const result = call();
        totals.set(step, (totals.get(step) ?? 0) + performance.now() - start);
        return result;
    };

    const loadStart = performance.now();
    await init();
    const load = performance.now() - loadStart;

    const prf = random(32);
    const wrap = await passkeyWrap(prf, random(32));
    const record = (start) => JSON.stringify({
        ...JSON.parse(start),
        account_id: ACCOUNT,
        device_id: "laptop",
        source_address: "192.0.2.7",
        created_at: now(),
        expires_at: now() + 60,
    });
    const answer = (approval, stored) => JSON.stringify({
        ...JSON.parse(approval),
        approver_device_id: "phone",
        expires_at: JSON.parse(stored).expires_at,
    });

    // One whole exchange; returns what is needed for the refusal checks.
    const exchange = (measure, damage) => {
        const laptop = new Session(ACCOUNT, "laptop");
        const phone = new Session(ACCOUNT, "phone");
        // The module wipes its own copy, so each call gets a fresh one.
        measure("unlock with passkey", () => phone.unlockWithPasskey(prf.slice(), wrap));
        const start = measure("start request (new device)", () => laptop.startQrUnlock("Firefox on Linux", now()));
        const stored = record(start);
        measure("accept record (new device)", () => laptop.acceptQrRecord(stored));
        const code = measure("QR text (new device)", () => laptop.qrUnlockText(ORIGIN));
        measure("scan (phone)", () => phone.scanQr(code, ORIGIN));
        measure("review (phone)", () => phone.reviewQr(stored, now()));
        const approval = measure("approve (phone)", () => phone.approveQr(now()));
        let reply = answer(approval, stored);
        if (damage) reply = damage(reply);
        let opened = true;
        try {
            measure("open answer (new device)", () => laptop.finishQrUnlock(reply, now()));
        } catch {
            opened = false;
        }
        const state = laptop.lockState();
        const relayed = [start, stored, approval, reply].join("");
        const secret = code.split("&s=")[1];
        laptop.free();
        phone.free();
        return { opened, state, code, stored, relayed, secret };
    };
    const quiet = (_, call) => call();

    const good = exchange(quiet);
    expect(good.opened && good.state === "unlocked", "the exchange unlocks the new device");
    expect(!good.relayed.includes(good.secret), "no relayed message holds the QR secret");
    const bad = exchange(quiet, (reply) => {
        const value = JSON.parse(reply);
        value.expires_at += 1;
        return JSON.stringify(value);
    });
    expect(!bad.opened && bad.state === "no-passkey-key", "a changed answer leaves it locked");
    const stranger = new Session(ACCOUNT, "phone");
    throws(() => stranger.scanQr(good.code, "https://other.example"), "a code of another server");
    stranger.scanQr(good.code, ORIGIN);
    throws(() => stranger.reviewQr(good.stored, now()), "a review from a locked phone");
    throws(() => stranger.unlockWithPasskey(random(31), wrap), "a short passkey output");
    stranger.free();

    for (let round = 0; round < 20; round += 1) exchange(quiet);
    for (let round = 0; round < iterations; round += 1) expect(exchange(timed).opened, `round ${round}`);
    return {
        load,
        isolated: crossOriginIsolated,
        steps: [...totals].map(([step, total]) => [step, total / iterations]),
    };
};
