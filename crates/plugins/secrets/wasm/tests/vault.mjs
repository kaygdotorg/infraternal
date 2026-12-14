/**
 * Loads the browser module built with the `vault` feature in Node and runs a personal vault through it (#830): make one,
 * add and change items, seal, take the stored file, open it on a second session, and check what crosses to the page.
 * With `--bench N` it also times each step over a vault of N logins and prints one JSON line of milliseconds.
 *
 * It fails if a hidden value reaches the page in a list, a refused write changes anything, an older file is taken, a
 * vault opens after its session locked, or a secret value is still in the module's memory after the session locked.
 * Write proofs (#830, D434) are checked against an independent recomputation here of the chunk chain, of the signed
 * message, and of the Ed25519 half of the composite signature with Node's own Ed25519 (the Rust tests check the ML-DSA
 * half), and against the chain and signature vectors in contracts/vectors/secrets/write-proof-v2-chain.json and
 * write-proof-v2-signature.json. Deriving the write key, signing, renaming a vault and reading its name must leave
 * nothing on the module's stack below what the module wipes.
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

/** RFC 10073's fixed prefix of the composite message representative, for checking the Ed25519 half here. */
const COMPOSITE_PREFIX = Buffer.from("CompositeAlgorithmSignatures2025");
/** RFC 10073's label of ML-DSA-65 + Ed25519 with SHA-512. */
const COMPOSITE_LABEL = Buffer.from("COMPSIG-MLDSA65-Ed25519-SHA512");
/** The context of a write proof (write_proof.rs `labels`, contracts/u5-roles.md §7). */
const WRITE_CONTEXT = "infraternal/secrets/write/v2";
/** The context of a delete proof. */
const DELETE_CONTEXT = "infraternal/secrets/delete/v2";

/** A big-endian unsigned integer of `size` bytes. */
const be = (value, size) => {
    const out = Buffer.alloc(8);
    out.writeBigUInt64BE(BigInt(value));
    return out.subarray(8 - size);
};
/** The 16 raw bytes of `vault_<32 hex>`. */
const vaultBytes = (vaultId) => Buffer.from(vaultId.slice("vault_".length), "hex");
/** The signed write message, laid out as docs/design/secrets-write-proof.md says. */
const writeMessage = (vaultId, expected, requestId, total, ciphertextHex, head) => Buffer.concat([
    vaultBytes(vaultId), be(expected, 8), be(expected + 1, 8), Buffer.from([requestId.length]), Buffer.from(requestId, "ascii"), be(total, 8),
    Buffer.from(ciphertextHex, "hex"), head,
]);
/** Link `h(i)` of a chunk, recomputed from the spec in docs/design/secrets-write-proof.md. */
const link = (index, offset, chunk, next) => createHash("sha256")
    .update("infraternal secrets write link v1\0")
    .update(be(index, 4)).update(be(offset, 8)).update(be(chunk.length, 4)).update(chunk).update(next).digest();
/** The terminator: file length, chunk count, and the wrap's SHA-256 on a create (`wrap` null on any other write). */
const end = (total, count, wrap) => {
    const hash = createHash("sha256").update("infraternal secrets write end v1\0").update(be(total, 8)).update(be(count, 4));
    if (wrap === null) hash.update(Buffer.from([0]));
    else hash.update(Buffer.from([1])).update(createHash("sha256").update(wrap).digest());
    return hash.digest();
};
/** Recomputes the chain of `file` over `chunks` and returns its head, checking every link the module gave. */
function chainHead(file, chunks, wrap) {
    let next = end(file.length, chunks.length, wrap);
    let at = file.length;
    for (let i = chunks.length - 1; i >= 0; i -= 1) {
        const { offset, len, next_link } = chunks[i];
        expect(offset + len === at && len > 0, `chunk ${i} ends where the next begins`);
        expect(Buffer.from(next_link, "base64url").equals(next), `chunk ${i} carries the next link`);
        next = link(i, offset, file.subarray(offset, offset + len), next);
        at = offset;
    }
    expect(at === 0, "the chunks start at 0");
    return next;
}
/** Checks the Ed25519 half of a composite proof over `message` with the Ed25519 half of `key` (both base64url). */
function ed25519HalfHolds(key, message, proof, context = WRITE_CONTEXT) {
    const keyBytes = Buffer.from(key, "base64url");
    const proofBytes = Buffer.from(proof, "base64url");
    const ctx = Buffer.from(context);
    const representative = Buffer.concat([
        COMPOSITE_PREFIX, COMPOSITE_LABEL, Buffer.from([ctx.length]), ctx, createHash("sha512").update(message).digest(),
    ]);
    const publicKey = createPublicKey({ key: { kty: "OKP", crv: "Ed25519", x: keyBytes.subarray(1952).toString("base64url") }, format: "jwk" });
    return verify(null, representative, publicKey, proofBytes.subarray(3309));
}
/** Checks an upload plan from `vaultSignUpload` against `envelope` (and `wrap` on a create) and the module's key. */
function checkPlan(plan, envelope, wrap, { vaultId, expected, writeKey, keyHash }) {
    const file = Buffer.from(envelope, "utf8");
    expect(plan.expected_generation === expected && plan.total_bytes === file.length, "the plan names the write");
    expect(plan.request_id === JSON.parse(envelope).request_id, "the plan carries the envelope's request id");
    expect(plan.write_key_sha256 === keyHash, "the plan names the key hash");
    expect(/^[A-Za-z0-9_-]{4498}$/.test(plan.write_proof), "the proof is a 3,373-byte composite signature");
    const head = chainHead(file, plan.chunks, wrap === null ? null : Buffer.from(wrap, "utf8"));
    const message = writeMessage(vaultId, expected, plan.request_id, file.length, JSON.parse(envelope).ciphertext_sha256, head);
    expect(plan.write_digest === createHash("sha256").update(message).digest("hex"), "write_digest is the SHA-256 of the signed bytes");
    expect(ed25519HalfHolds(writeKey, message, plan.write_proof), "the proof's Ed25519 half signs the documented message");
    expect(!ed25519HalfHolds(writeKey, message, plan.write_proof, DELETE_CONTEXT), "under the write context only");
    expect(!ed25519HalfHolds(writeKey, Buffer.concat([message, Buffer.from([0])]), plan.write_proof), "and nothing else");
}

/** The chain vector holds under this independent recomputation (the Rust test checks the same file). */
function chainVector() {
    const vector = JSON.parse(readFileSync(new URL("../../../../../contracts/vectors/secrets/write-proof-v2-chain.json", import.meta.url), "utf8"));
    const file = Buffer.from(vector.file, "utf8");
    const wrap = Buffer.from(vector.wrap, "utf8");
    expect(vector.write_context === WRITE_CONTEXT && vector.delete_context === DELETE_CONTEXT, "the vector's contexts");
    const chunks = vector.chunks.map((chunk, i) => ({ ...chunk, next_link: Buffer.from(vector.next_links_hex[i], "hex").toString("base64url") }));
    const head = chainHead(file, chunks, wrap);
    expect(head.toString("hex") === vector.chain_head_hex, "the vector's head");
    expect(end(file.length, chunks.length, wrap).toString("hex") === vector.end_hex, "the vector's terminator");
    expect(end(file.length, chunks.length, null).toString("hex") === vector.plain_end_hex, "the vector's plain terminator");
    expect(vector.generation === vector.expected_generation + 1, "the vector's generations");
    const message = writeMessage(vector.vault_id, vector.expected_generation, vector.request_id, file.length, vector.ciphertext_sha256_hex, head);
    expect(message.toString("hex") === vector.message_hex, "the vector's message");
    expect(createHash("sha256").update(message).digest("hex") === vector.write_digest_hex, "the vector's write_digest");
    const deleteMessage = Buffer.concat([vaultBytes(vector.vault_id), be(vector.delete_generation, 8)]);
    expect(deleteMessage.toString("hex") === vector.delete_message_hex, "the vector's delete message");
    console.log("write-proof chain vector: ok");
}

/**
 * The signature vector's short form and the Ed25519 halves of its two proofs hold under Node's own SHA-256 and Ed25519,
 * over the chain vector's messages. The Rust test the_signature_vector_holds checks the key derivation and both halves.
 */
function signatureVector() {
    const read = (name) => JSON.parse(readFileSync(new URL(`../../../../../contracts/vectors/secrets/${name}`, import.meta.url), "utf8"));
    const chain = read("write-proof-v2-chain.json");
    const vector = read("write-proof-v2-signature.json");
    expect(vector.vault_id === chain.vault_id, "the signature vector signs the chain vector's vault");
    const keyBytes = Buffer.from(vector.write_key_b64, "base64url");
    expect(keyBytes.length === 1984, "the vector's key is a 1,984-byte composite key");
    expect(createHash("sha256").update(keyBytes).digest("hex") === vector.write_key_sha256, "the vector's short form");
    const message = Buffer.from(chain.message_hex, "hex");
    const deleteMessage = Buffer.from(chain.delete_message_hex, "hex");
    expect(ed25519HalfHolds(vector.write_key_b64, message, vector.proof_b64), "the vector's write proof");
    expect(ed25519HalfHolds(vector.write_key_b64, deleteMessage, vector.delete_proof_b64, DELETE_CONTEXT), "the vector's delete proof");
    expect(!ed25519HalfHolds(vector.write_key_b64, deleteMessage, vector.delete_proof_b64), "the delete proof under its own context only");
    console.log("write-proof signature vector: ok");
}

/**
 * The initial value of the module's stack pointer: the first mutable i32 global, which the linker sets to the top of
 * the stack (the stack grows down from it).
 */
function stackTop(wasm) {
    let at = 8;
    const leb = () => { let value = 0, shift = 0, byte; do { byte = wasm[at++]; value += (byte & 0x7f) * 2 ** shift; shift += 7; } while (byte & 0x80); return value; };
    while (at < wasm.length) {
        const id = wasm[at++];
        const size = leb();
        const sectionEnd = at + size;
        if (id === 6) {
            for (let count = leb(); count > 0; count -= 1) {
                const type = wasm[at++];
                const mutable = wasm[at++];
                const op = wasm[at++];
                const value = op === 0x41 ? leb() : undefined;
                while (wasm[at] !== 0x0b) at += 1;
                at += 1;
                if (type === 0x7f && mutable === 1 && value !== undefined) return value;
            }
        }
        at = sectionEnd;
    }
    throw new Error("check failed: the module has no stack pointer global");
}

/**
 * Fills a window of free stack with a pattern, runs `call`, and returns how deep it went and how many bytes it left
 * behind. The window is the 496 KiB below the top 16 KiB (which hold the export's own frames); the module wipes 256 KiB
 * below its caller's frame, so anything left in the window under that is a leftover. The stack is 1 MiB, so the window
 * is stack whatever the memory layout. The call must reach into the window, or the check would prove nothing; a
 * shallow call reaches it only through the wipe itself, so for one that is how the check sees the wipe ran. `what`
 * names the call in a failure.
 */
function stackAfter(call, what = "the call") {
    const top = stackTop(bytes);
    const from = top - (512 << 10);
    const below = top - (16 << 10);
    expect(from >= 0, `the stack top is above 512 KiB (top ${top})`);
    const held = new Uint8Array(memory.buffer);
    held.fill(0xa5, from, below);
    call();
    let deepest = below;
    let left = 0;
    for (let i = from; i < below; i += 1) {
        if (held[i] !== 0xa5) { deepest = Math.min(deepest, i); if (held[i] !== 0) left += 1; }
    }
    expect(deepest > from, `${what} stayed inside the window`);
    expect(deepest < below, `${what} reached into the window (it ran inside the stack wipe), so the check is not vacuous`);
    return { used_below_kib: +((below - deepest) / 1024).toFixed(1), left_bytes: left };
}

/** Deriving the write key, signing, renaming a vault and reading its name leave nothing on the stack below the wiped
 * area. */
function stackHygiene() {
    const session = unlocked("stack");
    const made = JSON.parse(session.createVault("Stack"));
    const sealed = session.sealVault(made.vault_id, "stack-1");
    const wrapText = JSON.stringify(made.wrap);
    const key = stackAfter(() => session.vaultWriteKey(made.vault_id));
    const sign = stackAfter(() => session.vaultSignUpload(made.vault_id, sealed, wrapText, 256, 4096));
    // Time for one scrubbed call that derives the write key. The 256 KiB wipe is part of it, so the log shows what
    // the wipe costs next to the key work; `openVault` pays the same once to compare the key a device reports.
    const runs = 200;
    const started = performance.now();
    for (let i = 0; i < runs; i += 1) session.vaultWriteKey(made.vault_id);
    const keyMicros = +(((performance.now() - started) * 1000) / runs).toFixed(1);
    console.log(JSON.stringify({ stack_write_key: key, stack_sign_upload: sign, write_key_us: keyMicros }));
    expect(key.left_bytes === 0, `deriving the write key left ${key.left_bytes} bytes on the stack`);
    expect(sign.left_bytes === 0, `signing left ${sign.left_bytes} bytes on the stack`);
    // A vault name is as private as its items (#830): renaming and reading it run inside the wipe too.
    const rename = stackAfter(() => session.renameVault(made.vault_id, "Stack renamed"), "renameVault");
    const name = stackAfter(() => expect(session.vaultName(made.vault_id) === "Stack renamed", "the new name reads back"), "vaultName");
    console.log(JSON.stringify({ stack_rename_vault: rename, stack_vault_name: name }));
    expect(rename.left_bytes === 0, `renameVault left ${rename.left_bytes} bytes on the stack`);
    expect(name.left_bytes === 0, `vaultName left ${name.left_bytes} bytes on the stack`);
    session.free();
    console.log("stack: ok");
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
    expect(/^[A-Za-z0-9_-]{2646}$/.test(writeKey), "the write key is the 1,984-byte composite key in base64url");
    const keyHash = createHash("sha256").update(Buffer.from(writeKey, "base64url")).digest("hex");
    const wrapJson = JSON.stringify(created.wrap);
    refused(() => laptop.vaultSignUpload(created.vault_id, envelope1, "", 256, 4096), "a create without its wrap");
    refused(() => laptop.vaultSignUpload(created.vault_id, envelope1, wrapJson, 0, 4096), "a zero chunk size");
    refused(() => laptop.vaultSignUpload(created.vault_id, ` ${envelope1}`, wrapJson, 256, 4096), "the sealed file spelled differently");
    refused(() => laptop.vaultSignUpload(created.vault_id, envelope1, "corrupt-wrap", 256, 4096), "a wrap that is not one");
    refused(() => laptop.vaultSignUpload(created.vault_id, envelope1, JSON.stringify({ ...created.wrap, ciphertext: created.wrap.ciphertext.split("").reverse().join("") }), 256, 4096), "a wrap this vault was not created with");
    const plan1 = JSON.parse(laptop.vaultSignUpload(created.vault_id, envelope1, wrapJson, 256, 4096));
    checkPlan(plan1, envelope1, wrapJson, { vaultId: created.vault_id, expected: 0, writeKey, keyHash });
    expect(plan1.write_public_key === writeKey && plan1.chunks[0].len <= 256, "a create sends its key on a small chunk 0");
    const again = JSON.parse(laptop.vaultSignUpload(created.vault_id, envelope1, wrapJson, 256, 4096));
    expect(again.chunks.every((chunk, i) => chunk.next_link === plan1.chunks[i].next_link), "the chain is deterministic");
    expect(again.write_proof !== plan1.write_proof, "the ML-DSA half is hedged, so each proof differs");
    laptop.vaultCommitted(created.vault_id, envelope1);
    expect(laptop.vaultGeneration(created.vault_id) === 1, "the stored file is taken");
    refused(() => laptop.vaultCommitted(created.vault_id, envelope1), "the same file twice");

    // A second device opens what is stored, and edits it.
    const phone = unlocked("phone");
    // The write key a storing device reports must be this vault's own, as its short form or in full (JU5 P2).
    const otherKey = laptop.vaultWriteKey(JSON.parse(laptop.createVault("Other")).vault_id);
    const otherHash = createHash("sha256").update(Buffer.from(otherKey, "base64url")).digest("hex");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, otherKey), "another vault's full write key");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, otherHash), "another vault's short write key");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, ""), "no write key at all");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, keyHash.toUpperCase()), "the short form in capitals");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, `${writeKey}A`), "a full key with a byte more");
    try {
        phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, otherKey);
    } catch (error) {
        expect(String(error.message) === "the vault's stored write key is not its own", "a foreign key says so, so the page can tell it apart");
    }
    refused(() => phone.vaultItems(created.vault_id), "a vault a refused open kept");
    phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, writeKey);
    phone.closeVault(created.vault_id);
    phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 1, keyHash);
    expect(phone.revealField(created.vault_id, itemId, "password") === first[1].value, "the second device reads the same value");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, created.binding, 2, keyHash), "an older file than seen");
    refused(() => phone.openVault(created.vault_id, wrapJson, envelope1, "00".repeat(32), 1, keyHash), "a pinned binding that differs");
    const changed = [...first.slice(0, 2), { id: "pin", key: "PIN", type: "hidden", value: "0042" }];
    phone.replaceItem(created.vault_id, itemId, "renamed", JSON.stringify(changed));
    const envelope2 = phone.sealVault(created.vault_id, "req-2");
    expect(phone.vaultWriteKey(created.vault_id) === writeKey, "a second device derives the same write key");
    refused(() => phone.vaultSignUpload(created.vault_id, envelope2, wrapJson, 2048, 4096), "a later write with a wrap");
    refused(() => phone.vaultSignUpload(created.vault_id, envelope1, "", 2048, 4096), "a file this copy did not seal");
    const plan2 = JSON.parse(phone.vaultSignUpload(created.vault_id, envelope2, "", 2048, 4096));
    checkPlan(plan2, envelope2, null, { vaultId: created.vault_id, expected: 1, writeKey, keyHash });
    expect(plan2.write_public_key === null, "a later write sends no key");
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
    session.vaultSignUpload(created.vault_id, sealed, JSON.stringify(created.wrap), 256, 4096);
    session.vaultCommitted(created.vault_id, sealed);
    expect(session.revealField(created.vault_id, itemId, "pin") === pin, "reveal after commit");
    const reader = unlocked("scan-reader");
    reader.openVault(created.vault_id, JSON.stringify(created.wrap), sealed, created.binding, 1, session.vaultWriteKey(created.vault_id));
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
    // The open compares the reported key, which derives the vault's own: that cost is part of every open.
    const writeKey = session.vaultWriteKey(made.vault_id);
    const [openMs] = time(() => reader.openVault(made.vault_id, JSON.stringify(made.wrap), sealed, made.binding, 1, writeKey));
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
chainVector();
signatureVector();
stackHygiene();
forgetsAfterLock();
if (BENCH > 0) bench(BENCH);
