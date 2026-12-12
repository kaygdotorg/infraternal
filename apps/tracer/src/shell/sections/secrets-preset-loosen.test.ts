// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Changing the preset from a web tab (#830, D503, "The loosening confirmation"): tightening needs no prompt, loosening
 * needs a fresh passkey assertion over a single-use, domain-separated challenge while Secrets is unlocked, a stale `from`
 * is refused, and a tightening cancels a loosening that is waiting or whose prompt is open.
 */
import { afterAll, beforeAll, beforeEach, expect, test } from "bun:test";
import { installFakeIndexedDb } from "../../../test/fake-indexeddb";
import { recoveryAuth } from "../../auth";
import { createKvStore, type KvStore } from "../../kv-store";
import { readPreset, type UnlockPreset } from "./secrets-preset";
import { LOOSENING_LIFETIME_MS, createPresetChanger, looseningChallenge, rawEs256Signature, type PasskeyKey, type PendingLoosening, type PresetChange, type PresetChangerDeps } from "./secrets-preset-loosen";

/**
 * The global IndexedDB as this file found it, put back when the file ends. In the gate every test file shares one process,
 * and a double left installed here would be the one a later file's sign-in opens and keeps (#830).
 */
const originalIndexedDb = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
afterAll(() => {
  if (originalIndexedDb) Object.defineProperty(globalThis, "indexedDB", originalIndexedDb);
  else delete (globalThis as unknown as { indexedDB?: unknown }).indexedDB;
});

/** The origin of the page the tests pretend to be. */
const ORIGIN = "https://kayg.example";
/** That page's relying party: its host name. */
const RP_ID = "kayg.example";
/** The account's one passkey id, as bytes. */
const KEY = new Uint8Array(16).fill(7);
/** The same id as base64url, as `/auth/wraps` lists it. */
const KEY_ID = recoveryAuth.base64url(KEY);

/** The passkey's ES256 key pair: the private half signs test assertions, the public half is what the tab checks against. */
let keyPair: CryptoKeyPair;
/** The account's passkey as the changer's key source gives it: id and public key. */
let passkey: PasskeyKey;

/** A DER `SEQUENCE { INTEGER r, INTEGER s }` from a raw 64-byte P-256 signature, as authenticators return ES256. */
function derSignature(raw: Uint8Array): Uint8Array {
  const integer = (bytes: Uint8Array): number[] => {
    let start = 0;
    while (start < bytes.length - 1 && bytes[start] === 0) start += 1;
    const body = [...bytes.slice(start)];
    if (body[0]! & 0x80) body.unshift(0);
    return [0x02, body.length, ...body];
  };
  const body = [...integer(raw.slice(0, 32)), ...integer(raw.slice(32))];
  return Uint8Array.from([0x30, body.length, ...body]);
}

/** Signs `authenticatorData || SHA-256(clientDataJSON)` with `key`, the bytes a WebAuthn assertion signature covers. */
async function signAssertion(key: CryptoKey, data: Uint8Array<ArrayBuffer>, client: Uint8Array<ArrayBuffer>): Promise<Uint8Array> {
  const signed = new Uint8Array([...data, ...new Uint8Array(await crypto.subtle.digest("SHA-256", client))]);
  if (key.algorithm.name === "ECDSA") return derSignature(new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, signed)));
  return new Uint8Array(await crypto.subtle.sign("RSASSA-PKCS1-v1_5", key, signed));
}

beforeAll(async () => {
  keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]) as CryptoKeyPair;
  passkey = { id: KEY_ID, publicKey: { alg: -7, spki: new Uint8Array(await crypto.subtle.exportKey("spki", keyPair.publicKey)) } };
});

/** A fresh preset database for each test. */
let store: KvStore;
/** Every `credentials.get` request, in order. */
let prompts: CredentialRequestOptions[] = [];
/** What the next prompt answers with; by default a good assertion over the challenge it was given. */
let answer: (options: CredentialRequestOptions) => Promise<unknown>;
/** Whether Secrets is unlocked in the pretend tab. */
let unlocked = true;
/** The pretend clocks. */
let mono = 1_000, wall = 1_700_000_000_000;

/** The parts of a test assertion a case can change; each defaults to a good one. */
interface AssertionChange {
  type?: string; origin?: string; rpId?: string; flags?: number; keyId?: Uint8Array; challenge?: Uint8Array;
  crossOrigin?: unknown; dataLength?: number; signWith?: CryptoKey; signature?: Uint8Array;
}

/** A passkey assertion signed by the test passkey, with the given parts changed; each defaults to a good one for `challenge`. */
async function assertion(challenge: Uint8Array, change: AssertionChange = {}) {
  const client = new TextEncoder().encode(JSON.stringify({
    type: change.type ?? "webauthn.get", challenge: recoveryAuth.base64url(change.challenge ?? challenge),
    origin: change.origin ?? ORIGIN, crossOrigin: change.crossOrigin ?? false,
  }));
  const rpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(change.rpId ?? RP_ID)));
  const data = new Uint8Array(37);
  data.set(rpHash);
  data[32] = change.flags ?? 0x05;
  const sent = data.slice(0, change.dataLength ?? 37);
  const signature = change.signature ?? await signAssertion(change.signWith ?? keyPair.privateKey, sent, client);
  return { rawId: (change.keyId ?? KEY).buffer, response: { clientDataJSON: client.buffer, authenticatorData: sent.buffer, signature: signature.buffer } };
}

/** The challenge bytes a prompt asked to sign. */
const challengeOf = (options: CredentialRequestOptions): Uint8Array => new Uint8Array(options.publicKey!.challenge as ArrayBuffer);

/** A changer over the test's store, prompt and clocks. */
function changer(extra: Partial<PresetChangerDeps> = {}) {
  return createPresetChanger({
    store,
    unlocked: () => unlocked,
    passkeys: async () => [passkey],
    credentials: { get: async (options) => { prompts.push(options!); return await answer(options!) as Credential; } },
    origin: ORIGIN,
    rpId: RP_ID,
    clock: { mono: () => mono, wall: () => wall },
    ...extra,
  });
}

/** Stores `preset` as this device's choice. */
const stored = (preset: UnlockPreset) => store.write("preset", { v: 1, preset, switches: {} });
/** This device's preset now. */
const current = async () => (await readPreset(store)).preset;

beforeEach(() => {
  installFakeIndexedDb();
  store = createKvStore("infraternal-secrets-preset", "test storage");
  prompts = [];
  answer = (options) => assertion(challengeOf(options));
  unlocked = true;
  mono = 1_000;
  wall = 1_700_000_000_000;
});

test("tightening applies at once with no passkey prompt, even while Secrets is locked", async () => {
  await stored("relaxed");
  unlocked = false;
  expect(await changer().tighten("careful")).toBe("changed");
  expect(prompts).toEqual([]);
  expect(await current()).toBe("careful");
});

test("loosening needs a passkey assertion and then writes", async () => {
  await stored("careful");
  const presets = changer();
  const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(prompts).toEqual([]);
  expect(await current()).toBe("careful");
  expect(await presets.confirmLoosening(pending)).toBe("changed");
  expect(prompts.length).toBe(1);
  const request = prompts[0]!.publicKey!;
  expect(request.userVerification).toBe("required");
  expect(request.extensions).toBeUndefined();
  expect(request.allowCredentials?.map((c) => recoveryAuth.base64url(new Uint8Array(c.id as ArrayBuffer)))).toEqual([KEY_ID]);
  expect(await current()).toBe("relaxed");
});

test("loosening is refused while Secrets is locked in this tab", async () => {
  await stored("careful");
  unlocked = false;
  expect(await changer().beginLoosening("careful", "balanced")).toBe("locked");
  expect(prompts).toEqual([]);
  expect(await current()).toBe("careful");
});

test("a dismissed prompt or a bad assertion changes nothing", async () => {
  await stored("careful");
  const presets = changer();
  const cases: Array<[(options: CredentialRequestOptions) => Promise<unknown>, PresetChange]> = [
    [async () => { throw new DOMException("no", "NotAllowedError"); }, "cancelled"],
    [async () => null, "cancelled"],
    [async (o) => assertion(challengeOf(o), { challenge: new Uint8Array(32) }), "refused"],
    [async (o) => assertion(challengeOf(o), { type: "webauthn.create" }), "refused"],
    [async (o) => assertion(challengeOf(o), { origin: "https://evil.example" }), "refused"],
    [async (o) => assertion(challengeOf(o), { rpId: "evil.example" }), "refused"],
    [async (o) => assertion(challengeOf(o), { flags: 0x01 }), "refused"],
    [async (o) => assertion(challengeOf(o), { keyId: new Uint8Array(16).fill(9) }), "refused"],
  ];
  for (const [respond, outcome] of cases) {
    answer = respond;
    const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
    expect(await presets.confirmLoosening(pending)).toBe(outcome);
    expect(await current()).toBe("careful");
  }
});

test("a challenge is single use", async () => {
  await stored("careful");
  const presets = changer();
  const pending = await presets.beginLoosening("careful", "balanced") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("changed");
  await stored("careful");
  expect(await presets.confirmLoosening(pending)).toBe("cancelled");
  expect(prompts.length).toBe(1);
  expect(await current()).toBe("careful");
});

test("a challenge expires at exactly 120 seconds on either clock", async () => {
  await stored("careful");
  const presets = changer();
  let pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  mono += LOOSENING_LIFETIME_MS;
  expect(await presets.confirmLoosening(pending)).toBe("expired");
  pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  wall += LOOSENING_LIFETIME_MS;
  expect(await presets.confirmLoosening(pending)).toBe("expired");
  pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  wall -= 1;
  expect(await presets.confirmLoosening(pending)).toBe("expired");
  expect(prompts).toEqual([]);
  expect(await current()).toBe("careful");
});

test("a stale from is refused after the assertion", async () => {
  await stored("careful");
  const presets = changer();
  const pending = await presets.beginLoosening("balanced", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("stale");
  expect(await current()).toBe("careful");
});

test("another tab's change between the tap and the write is refused", async () => {
  await stored("balanced");
  const presets = changer();
  answer = async (options) => { await stored("careful"); return assertion(challengeOf(options)); };
  const pending = await presets.beginLoosening("balanced", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("stale");
  expect(await current()).toBe("careful");
});

test("a tightening cancels a waiting loosening", async () => {
  await stored("balanced");
  const presets = changer();
  const pending = await presets.beginLoosening("balanced", "relaxed") as PendingLoosening;
  expect(await presets.tighten("careful")).toBe("changed");
  expect(await presets.confirmLoosening(pending)).toBe("cancelled");
  expect(prompts).toEqual([]);
  expect(await current()).toBe("careful");
});

test("a tightening cancels a loosening whose prompt is still open", async () => {
  await stored("balanced");
  const presets = changer();
  let tap!: () => void;
  answer = (options) => new Promise((resolve) => { tap = () => resolve(assertion(challengeOf(options))); });
  const pending = await presets.beginLoosening("balanced", "relaxed") as PendingLoosening;
  const confirming = presets.confirmLoosening(pending);
  await Promise.resolve();
  expect(await presets.tighten("careful")).toBe("changed");
  // Restore Balanced so only the cancel, not the from-check, can stop the write.
  await stored("balanced");
  tap();
  expect(await confirming).toBe("cancelled");
  expect(await current()).toBe("balanced");
});

test("the challenge is domain separated and binds kind, vault, from, to and nonce", async () => {
  const nonce = new Uint8Array(32).fill(1);
  const base = recoveryAuth.base64url(await looseningChallenge("preset", "", "careful", "relaxed", nonce));
  const variants = await Promise.all([
    looseningChallenge("vault_ask_every_time", "", "careful", "relaxed", nonce),
    looseningChallenge("preset", "v1", "careful", "relaxed", nonce),
    looseningChallenge("preset", "", "balanced", "relaxed", nonce),
    looseningChallenge("preset", "", "careful", "balanced", nonce),
    looseningChallenge("preset", "", "careful", "relaxed", new Uint8Array(32).fill(2)),
    // Moving a byte from one field to the next must not give the same challenge.
    looseningChallenge("preset", "", "carefu", "lrelaxed", nonce),
  ]);
  expect(new Set([base, ...variants.map((bytes) => recoveryAuth.base64url(bytes))]).size).toBe(7);
  await expect(looseningChallenge("preset", "", "careful", "relaxed", new Uint8Array(31))).rejects.toThrow();
});

test("a junk signature from a device that names an allowed passkey is refused; the real signature is accepted", async () => {
  await stored("careful");
  const presets = changer();
  answer = (options) => assertion(challengeOf(options), { signature: derSignature(new Uint8Array(64).fill(1)) });
  let pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("refused");
  const other = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]) as CryptoKeyPair;
  answer = (options) => assertion(challengeOf(options), { signWith: other.privateKey });
  pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("refused");
  expect(await current()).toBe("careful");
  answer = (options) => assertion(challengeOf(options));
  pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("changed");
  expect(await current()).toBe("relaxed");
});

test("an RS256 passkey is checked with its own key", async () => {
  await stored("careful");
  const rsa = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" }, false, ["sign", "verify"]) as CryptoKeyPair;
  const rsaKey: PasskeyKey = { id: KEY_ID, publicKey: { alg: -257, spki: new Uint8Array(await crypto.subtle.exportKey("spki", rsa.publicKey)) } };
  const presets = changer({ passkeys: async () => [rsaKey] });
  answer = (options) => assertion(challengeOf(options));
  let pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("refused");
  answer = (options) => assertion(challengeOf(options), { signWith: rsa.privateKey });
  pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("changed");
});

test("an RS256 passkey with a modulus under 2048 bits is refused even when its signature is good", async () => {
  await stored("careful");
  const weak = await crypto.subtle.generateKey({ name: "RSASSA-PKCS1-v1_5", modulusLength: 1024, publicExponent: Uint8Array.of(1, 0, 1), hash: "SHA-256" }, false, ["sign", "verify"]) as CryptoKeyPair;
  const weakKey: PasskeyKey = { id: KEY_ID, publicKey: { alg: -257, spki: new Uint8Array(await crypto.subtle.exportKey("spki", weak.publicKey)) } };
  const presets = changer({ passkeys: async () => [weakKey] });
  answer = (options) => assertion(challengeOf(options), { signWith: weak.privateKey });
  const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("refused");
  expect(await current()).toBe("careful");
});

test("with no passkey public key to check against, a web tab refuses to loosen and asks for nothing", async () => {
  await stored("careful");
  const presets = changer({ passkeys: async () => [{ id: KEY_ID }] });
  expect(await presets.beginLoosening("careful", "relaxed")).toBe("unsupported");
  expect(prompts).toEqual([]);
  expect(await presets.tighten("careful")).toBe("changed");
  expect(await current()).toBe("careful");
});

test("the passkey's own relying party is asked for and checked, such as a parent domain", async () => {
  await stored("careful");
  const parent: PasskeyKey = { ...passkey, rpId: "example" };
  const presets = changer({ passkeys: async () => [parent] });
  // Signed for the page's host name, not the passkey's relying party: refused.
  let pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("refused");
  expect(prompts[0]!.publicKey!.rpId).toBe("example");
  answer = (options) => assertion(challengeOf(options), { rpId: "example" });
  pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("changed");
});

test("passkeys of two relying parties are never offered in one prompt", async () => {
  await stored("careful");
  const otherId = recoveryAuth.base64url(new Uint8Array(16).fill(8));
  const presets = changer({ passkeys: async () => [{ ...passkey, rpId: "kayg.example" }, { ...passkey, id: otherId, rpId: "example" }] });
  const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("changed");
  const request = prompts[0]!.publicKey!;
  expect(request.rpId).toBe("kayg.example");
  expect(request.allowCredentials?.map((c) => recoveryAuth.base64url(new Uint8Array(c.id as ArrayBuffer)))).toEqual([KEY_ID]);
});

/** A key source that answers only when the test releases it, oldest call first or in any order the test picks. */
function heldPasskeys() {
  const waiting: Array<() => void> = [];
  return {
    passkeys: () => new Promise<PasskeyKey[]>((resolve) => { waiting.push(() => resolve([passkey])); }),
    release: (index: number) => waiting[index]!(),
    count: () => waiting.length,
  };
}

test("a tightening during a loosening's start cancels it, so it is never installed", async () => {
  await stored("balanced");
  const held = heldPasskeys();
  const presets = changer({ passkeys: held.passkeys });
  const begun = presets.beginLoosening("balanced", "relaxed");
  expect(held.count()).toBe(1);
  expect(await presets.tighten("careful")).toBe("changed");
  await stored("balanced"); // only the cancel, not the from-check, may stop the write
  held.release(0);
  const pending = await begun;
  expect(pending).toBe("cancelled");
  if (typeof pending === "object") expect(await presets.confirmLoosening(pending)).toBe("cancelled");
  expect(prompts).toEqual([]);
  expect(await current()).toBe("balanced");
});

test("of two overlapping starts, only the later one counts, whichever finishes first", async () => {
  await stored("careful");
  const held = heldPasskeys();
  const presets = changer({ passkeys: held.passkeys });
  const first = presets.beginLoosening("careful", "relaxed");
  const second = presets.beginLoosening("careful", "balanced");
  held.release(1);
  const later = await second;
  held.release(0);
  expect(await first).toBe("cancelled");
  expect(typeof later).toBe("object");
  expect(await presets.confirmLoosening(later as PendingLoosening)).toBe("changed");
  expect(await current()).toBe("balanced");
});

test("a clock that reads NaN fails closed as expired", async () => {
  await stored("careful");
  for (const broken of ["mono", "wall"] as const) {
    const presets = changer();
    const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
    if (broken === "mono") mono = Number.NaN; else wall = Number.NaN;
    expect(await presets.confirmLoosening(pending)).toBe("expired");
    mono = 1_000;
    wall = 1_700_000_000_000;
  }
  expect(prompts).toEqual([]);
  expect(await current()).toBe("careful");
});

test("a cross-origin frame, a missing presence flag or short authenticator data is refused", async () => {
  await stored("careful");
  const presets = changer();
  for (const change of [{ crossOrigin: true }, { flags: 0x04 }, { dataLength: 36 }] satisfies AssertionChange[]) {
    answer = (options) => assertion(challengeOf(options), change);
    const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
    expect(await presets.confirmLoosening(pending)).toBe("refused");
  }
  expect(await current()).toBe("careful");
});

test("confirming the same loosening twice opens one prompt and writes once", async () => {
  await stored("careful");
  const presets = changer();
  const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  const [first, second] = await Promise.all([presets.confirmLoosening(pending), presets.confirmLoosening(pending)]);
  expect([first, second]).toEqual(["changed", "cancelled"]);
  expect(prompts.length).toBe(1);
});

test("a challenge that expires while the prompt is open is refused", async () => {
  await stored("careful");
  const presets = changer();
  answer = async (options) => { mono += LOOSENING_LIFETIME_MS; return assertion(challengeOf(options)); };
  const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
  expect(await presets.confirmLoosening(pending)).toBe("expired");
  expect(prompts.length).toBe(1);
  expect(await current()).toBe("careful");
});

test("a DER signature cut off inside an integer header is refused", () => {
  // r is whole; the last byte starts s's header but its length byte is missing.
  expect(rawEs256Signature(Uint8Array.of(0x30, 0x06, 0x02, 0x03, 0x01, 0x02, 0x03, 0x02))).toBeUndefined();
  // The same shape with both headers whole is accepted, so the refusal above is about the cut.
  const whole = rawEs256Signature(Uint8Array.of(0x30, 0x08, 0x02, 0x03, 0x01, 0x02, 0x03, 0x02, 0x01, 0x04));
  expect(whole?.[31]).toBe(0x03);
  expect(whole?.[63]).toBe(0x04);
});

test("a crossOrigin that is anything but false or absent is refused", async () => {
  await stored("careful");
  const presets = changer();
  for (const crossOrigin of ["true", "false", 1, 0, {}]) {
    answer = (options) => assertion(challengeOf(options), { crossOrigin });
    const pending = await presets.beginLoosening("careful", "relaxed") as PendingLoosening;
    expect(await presets.confirmLoosening(pending)).toBe("refused");
  }
  expect(await current()).toBe("careful");
});
