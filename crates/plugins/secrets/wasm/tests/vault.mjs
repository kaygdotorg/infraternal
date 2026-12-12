/**
 * Loads the browser module built with the `vault` feature in Node and runs a personal vault through it (#830): make one,
 * add and change items, seal, take the stored file, open it on a second session, and check what crosses to the page.
 * With `--bench N` it also times each step over a vault of N logins and prints one JSON line of milliseconds.
 *
 * It fails if a hidden value reaches the page in a list, a refused write changes anything, an older file is taken, a
 * vault opens after its session locked, a write proof does not verify with Node's own Ed25519 over the message rebuilt
 * here, or a secret value is still in the module's memory after the session locked.
 *
 * Usage: node vault.mjs <out-dir of INFRATERNAL_SECRETS_WASM_FEATURES=vault scripts/build-secrets-wasm> [--bench N]
 */

import { createCipheriv, createHash, createPublicKey, hkdfSync, randomBytes, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

/** The build output directory holding the module and its loader. */
const out = resolve(process.argv[2]);
/** Where `--bench` sits in the arguments, or -1. */
const benchAt = process.argv.indexOf("--bench");
/** How many logins to time over; 0 skips the bench. */
const BENCH = benchAt > 0 ? Number(process.argv[benchAt + 1]) : 0;
/** The account id every session in this test uses. */
const ACCOUNT = "0195c0a0-1111-7000-8000-000000000001";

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
/** Base64url text of `bytes`, as the wrap format stores it. */
const b64 = (bytes) => Buffer.from(bytes).toString("base64url");

/** The wasm module itself. */
const bytes = readFileSync(join(out, "infraternal_secrets_wasm_bg.wasm"));
/** The generated loader, initialised with `bytes` below. */
const loader = await import(pathToFileURL(join(out, "infraternal_secrets_wasm.js")).href);
const { memory } = await loader.default({ module_or_path: bytes });
const { Session } = loader;

/** The account's passkey wrap of `accountKey`, as contracts/keywrap.md makes it. */
function passkeyWrap(prf, accountKey) {
    const info = `infraternal/keywrap/v1|${ACCOUNT}|passkey`;
    const salt = randomBytes(32);
    const nonce = randomBytes(12);
    const key = Buffer.from(hkdfSync("sha256", prf, salt, info, 32));
    const cipher = createCipheriv("aes-256-gcm", key, nonce);
    cipher.setAAD(Buffer.from(info));
    const ciphertext = Buffer.concat([cipher.update(accountKey), cipher.final(), cipher.getAuthTag()]);
    return JSON.stringify({ salt: b64(salt), nonce: b64(nonce), ciphertext: b64(ciphertext) });
}

/** The passkey PRF output the test pretends the authenticator gave. */
const prf = randomBytes(32);
/** The account key that passkey wraps. */
const accountKey = randomBytes(32);
/** The account's stored passkey wrap. */
const wrap = passkeyWrap(prf, accountKey);
/** A session of the account, unlocked by the passkey. */
function unlocked(device) {
    const session = new Session(ACCOUNT, device);
    session.unlockWithPasskey(Uint8Array.from(prf), wrap);
    return session;
}

/** Login `n`'s fields: a username, a random password and a website. */
const login = (n) => [
    { id: "user", key: "Username", type: "text", value: `user${n}@example.com` },
    { id: "password", key: "Password", type: "hidden", value: `pw-${n}-${b64(randomBytes(9))}` },
    { id: "site", key: "Website", type: "url", value: `https://site${n}.example.com/login` },
];

/**
 * The bytes a write proof signs, rebuilt here from contracts/secrets.md rather than taken from the module, so a
 * proof that verifies proves the two agree: `write/v1 | vault | expected | generation | binding | nonce | digest |
 * request`, and for a vault's first write `| sha256(wrap)` after it.
 */
function proofMessage(vaultId, expected, envelope, wrap) {
    const parts = ["infraternal/secrets/write/v1", vaultId, expected, envelope.generation, envelope.account_key_binding, envelope.nonce, envelope.ciphertext_sha256, envelope.request_id];
    if (wrap !== undefined) parts.push(createHash("sha256").update(wrap).digest("hex"));
    return Buffer.from(parts.join("|"));
}

/** Whether `proof` verifies under the 32-byte `writeKey` with Node's Ed25519 (both unpadded base64url). */
function nodeVerifies(writeKey, message, proof) {
    const key = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: writeKey }, format: "jwk" });
    return verify(null, message, key, Buffer.from(proof, "base64url"));
}

/** Makes, fills, seals and commits a vault, opens it on a second session, edits it, then locks. */
function flow() {
    // Make, fill, seal, commit.
    const laptop = unlocked("laptop");
    const created = JSON.parse(laptop.createVault("Personal"));
    expect(laptop.vaultGeneration(created.vault_id) === 0, "a new vault is at generation 0");
    expect(laptop.vaultName(created.vault_id) === "Personal", "the vault has its name");
    const first = login(1);
    const itemId = laptop.addItem(created.vault_id, "site1.example.com", "login", JSON.stringify(first));
    const listed = JSON.parse(laptop.vaultItems(created.vault_id));
    expect(listed.length === 1 && listed[0].name === "site1.example.com", "the item is listed");
    const password = listed[0].fields.find((field) => field.id === "password");
    expect(password.secret === true && password.value === null, "a hidden value stays in the module in lists");
    expect(!laptop.vaultItems(created.vault_id).includes(first[1].value), "the password text is nowhere in the list");
    expect(laptop.revealField(created.vault_id, itemId, "password") === first[1].value, "reveal gives the one value");
    refused(() => laptop.addItem(created.vault_id, "x", "login", JSON.stringify([{ id: "a b", key: "x", type: "text", value: "" }])), "a bad field id");
    refused(() => laptop.addItem(created.vault_id, "x", "script", "[]"), "an unknown kind");

    const envelope1 = laptop.sealVault(created.vault_id, "req-1");
    expect(JSON.parse(envelope1).generation === 1, "the first file is generation 1");
    expect(!envelope1.includes(first[1].value) && !envelope1.includes("site1"), "the sealed file is ciphertext");
    expect(laptop.vaultGeneration(created.vault_id) === 0, "sealing alone changes nothing");
    const writeKey = laptop.vaultWriteKey(created.vault_id);
    expect(/^[A-Za-z0-9_-]{43}$/.test(writeKey), "the write key is 32 bytes of base64url");
    const proof1 = laptop.vaultCreateProof(created.vault_id, envelope1, JSON.stringify(created.wrap));
    expect(/^[A-Za-z0-9_-]{86}$/.test(proof1), "the write proof is a 64-byte signature");
    expect(proof1 === laptop.vaultCreateProof(created.vault_id, envelope1, JSON.stringify(created.wrap)), "a proof is deterministic");
    expect(proof1 !== laptop.vaultWriteProof(created.vault_id, envelope1), "a create proof also binds the wrap");
    const sealed1 = JSON.parse(envelope1);
    expect(nodeVerifies(writeKey, proofMessage(created.vault_id, 0, sealed1, JSON.stringify(created.wrap)), proof1), "Node's Ed25519 verifies the create proof");
    expect(!nodeVerifies(writeKey, proofMessage(created.vault_id, 0, sealed1), proof1), "the create proof is not a plain write proof");
    expect(nodeVerifies(writeKey, proofMessage(created.vault_id, 0, sealed1), laptop.vaultWriteProof(created.vault_id, envelope1)), "Node's Ed25519 verifies the write proof");
    laptop.vaultCommitted(created.vault_id, envelope1);
    expect(laptop.vaultGeneration(created.vault_id) === 1, "the stored file is taken");
    refused(() => laptop.vaultCommitted(created.vault_id, envelope1), "the same file twice");

    // A second device opens what is stored, and edits it.
    const phone = unlocked("phone");
    const wrapJson = JSON.stringify(created.wrap);
    phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1);
    expect(phone.revealField(created.vault_id, itemId, "password") === first[1].value, "the second device reads the same value");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 2), "an older file than seen");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, "00".repeat(32), 1), "a pinned binding that differs");
    const changed = [...first.slice(0, 2), { id: "pin", key: "PIN", type: "hidden", value: "0042" }];
    phone.replaceItem(created.vault_id, itemId, "renamed", JSON.stringify(changed));
    const envelope2 = phone.sealVault(created.vault_id, "req-2");
    expect(phone.vaultWriteKey(created.vault_id) === writeKey, "a second device derives the same write key");
    const proof2 = phone.vaultWriteProof(created.vault_id, envelope2);
    expect(proof2 !== proof1, "each write has its own proof");
    expect(nodeVerifies(writeKey, proofMessage(created.vault_id, 1, JSON.parse(envelope2)), proof2), "Node's Ed25519 verifies the second write's proof");
    refused(() => phone.vaultWriteProof(created.vault_id, envelope1), "a proof for a file this copy did not seal");
    refused(() => phone.vaultCreateProof(created.vault_id, envelope2, wrapJson), "a create proof for a stored vault");
    phone.vaultCommitted(created.vault_id, envelope2);
    const after = JSON.parse(phone.vaultItems(created.vault_id))[0];
    expect(after.name === "renamed" && after.fields.map((field) => field.id).join() === "user,password,pin", "the change is stored");

    // Lock forgets every open vault.
    phone.lock();
    refused(() => phone.vaultItems(created.vault_id), "reading after lock");
    refused(() => phone.createVault("x"), "making a vault while locked");
    laptop.free();
    phone.free();
    console.log("vault: ok");
}

/**
 * Fails if any 8-byte piece of the named values occurs in the module's memory: a copy partly overwritten, or split in
 * two, still gives part of a secret away.
 */
function expectForgotten(when, secrets) {
    const held = Buffer.from(memory.buffer);
    const holds = (value) => Array.from({ length: Math.floor(value.length / 8) }, (_, i) => value.subarray(i * 8, i * 8 + 8)).some((piece) => held.indexOf(piece) !== -1);
    const found = Object.entries(secrets).filter(([, value]) => holds(value)).map(([name]) => name);
    expect(found.length === 0, `${when}: left in memory: ${found.join(", ")}`);
}

/** Uses a vault the way the section does (add, reveal, list, edit, seal, prove, commit, open elsewhere), locks, and
 * looks for its values in the module's memory. */
function forgetsAfterLock() {
    const password = `pw-${randomBytes(18).toString("hex")}`;
    const pin = `pin-${randomBytes(18).toString("hex")}`;
    const user = `user-${randomBytes(18).toString("hex")}@example.com`;
    const fields = [
        { id: "user", key: "Username", type: "text", value: user },
        { id: "password", key: "Password", type: "hidden", value: password },
    ];
    const session = unlocked("scan");
    const created = JSON.parse(session.createVault("Scan"));
    const itemId = session.addItem(created.vault_id, "scan.example.com", "login", JSON.stringify(fields));
    expect(session.revealField(created.vault_id, itemId, "password") === password, "reveal");
    session.vaultItems(created.vault_id);
    session.replaceItem(created.vault_id, itemId, "scan.example.com", JSON.stringify([...fields, { id: "pin", key: "PIN", type: "hidden", value: pin }]));
    const sealed = session.sealVault(created.vault_id, "scan-1");
    session.vaultWriteKey(created.vault_id);
    session.vaultCreateProof(created.vault_id, sealed, JSON.stringify(created.wrap));
    session.vaultCommitted(created.vault_id, sealed);
    expect(session.revealField(created.vault_id, itemId, "pin") === pin, "reveal after commit");
    const reader = unlocked("scan-reader");
    reader.openVault(created.vault_id, JSON.stringify(created.wrap), sealed, created.binding, 1);
    expect(reader.revealField(created.vault_id, itemId, "password") === password, "reveal on a second copy");
    session.lock();
    reader.lock();
    session.free();
    reader.free();
    expectForgotten("vaults after lock and free", {
        password: Buffer.from(password),
        PIN: Buffer.from(pin),
    });
    console.log("vault memory: ok");
}

/** Times each step over a vault of `count` logins and prints one JSON line of milliseconds. */
function bench(count) {
    const time = (call) => {
        const start = performance.now();
        const result = call();
        return [performance.now() - start, result];
    };
    const session = unlocked("bench");
    const [createMs, made] = time(() => JSON.parse(session.createVault("Bench")));
    const [addMs] = time(() => {
        for (let n = 0; n < count; n += 1) session.addItem(made.vault_id, `site${n}.example.com`, "login", JSON.stringify(login(n)));
    });
    const [sealMs, sealed] = time(() => session.sealVault(made.vault_id, "bench-1"));
    const [commitMs] = time(() => session.vaultCommitted(made.vault_id, sealed));
    const [listMs] = time(() => session.vaultItems(made.vault_id));
    const reader = unlocked("bench-reader");
    const [openMs] = time(() => reader.openVault(made.vault_id, JSON.stringify(made.wrap), sealed, made.binding, 1));
    const first = JSON.parse(session.vaultItems(made.vault_id))[0];
    const [editSealMs] = time(() => {
        session.replaceItem(made.vault_id, first.id, "edited", JSON.stringify(login(0)));
        return session.sealVault(made.vault_id, "bench-2");
    });
    console.log(JSON.stringify({
        items: count, file_bytes: sealed.length,
        create_ms: +createMs.toFixed(2), add_all_ms: +addMs.toFixed(1), seal_ms: +sealMs.toFixed(1), commit_ms: +commitMs.toFixed(1),
        list_ms: +listMs.toFixed(1), open_ms: +openMs.toFixed(1), edit_and_seal_ms: +editSealMs.toFixed(1),
    }));
}

flow();
forgetsAfterLock();
if (BENCH > 0) bench(BENCH);
