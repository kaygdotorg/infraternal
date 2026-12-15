// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The roster signer seed opens only inside a ceremony (#801 U5, Q5 (c), G6; #926 P2-1, D504, kayg
 * 2026-12-12 21:40; orch Q1, Q2 and the salt separation of the #926 r3 paper review).
 *
 * A routine sign-in never asks the passkey for a signer input, never opens a wrap and holds no
 * seed; a server that asks for the signer input in its place, or stores it as the vault input, is
 * refused. The owner's new account is a setup ceremony: the new passkey is asked for its own signer
 * input (bound to its credential ID), the seed is made, saved and held only while the setup window
 * runs, and wiped when it ends, however it ends; a final error stops the window. Adding a passkey
 * is a ceremony too. An admin's ordinary sign-in never asks for or signs a genesis, the owner's
 * included, and its line offers nothing (orch ruling 2026-12-12). A setup the server keeps pending
 * (D26 amended 2026-12-12) holds the setup card until the genesis finishes, gives up no later than
 * its token's end, and ends with the expired message when it cannot finish.
 *
 * The fake passkey answers PRF like a real one: its output depends on the input asked (the
 * all-zero input, the vault input here, gives all-zero output; any other input its SHA-256), so a
 * wrap opens only when the ceremony asked for exactly the right input.
 */
import { afterEach, beforeEach, expect, jest, test } from "bun:test";
import { installFakeIndexedDb } from "../test/fake-indexeddb";
import {
  addSecondPasskey, approveJoinLinkTap, AuthError, failedAttempt, loginWithPasskey, logout, ownerGenesisSettled, post, registerOwner, RIGHT_AFTER_CREATE_LIMIT_MS,
  rosterSignInSettled, setupTokenLife, UnreachableError, useSignerPublicKey,
} from "./auth";
import { openSignerSeed, rosterAnchorMissing, sealSignerSeed, signerOnOtherPasskey, signerPrfInput } from "./roster-signer";
import {
  endRosterSetup, rosterSetupPhase, rosterSetupSettled, runSetupCeremony, SETUP_CONTINUE, SETUP_CONTINUE_HOLD_MS, SETUP_CONTINUE_PROMPT_MS,
  SETUP_EXPIRED, SETUP_GIVE_UP_MS, SETUP_HOST_SILENT, SETUP_PRESS_AGAIN, SETUP_UNREACHABLE, setupAction, setupPressNote, type SetupPhase, useSetupClock,
  watchRosterSetup,
} from "./roster-setup";

/** The signed-in account. */
const USER = "11111111-1111-4111-8111-111111111111";
/** base64url of the fake passkey's 16 zero-byte credential ID. */
const KEY_ID = "A".repeat(22);
/** base64url of a second passkey's credential ID (16 bytes of 0x10). */
const NEW_KEY_ID = "EBAQEBAQEBAQEBAQEBAQEA";
/** base64url of the 32 zero bytes the server uses as this passkey's vault (account key) PRF input. */
const VAULT_INPUT = "A".repeat(43);

/** Every passkey prompt the page made: the options it passed. */
let prompts: { kind: "get" | "create"; options: Record<string, unknown> }[] = [];
/** Every 64-byte array the page drew at random (new seeds) and every 64-byte plaintext it opened (opened seeds). */
let seeds: Uint8Array[] = [];
/** Actions sent to the fake server, in order. */
let seen: string[] = [];
/** Answers of the fake server by action; a number answers that HTTP status. */
let answers: Record<string, unknown> = {};
/** The last `roster-signer-save` body the fake server received. */
let savedWrap: { key_id?: string; sealed?: string; signer_public?: string } | undefined;
/**
 * How the fake passkey handles its next `get` prompts, in order: an entry replaces that prompt's answer (`answer` is
 * the answer it would give), `undefined` keeps it. Used up as prompts come.
 */
let getPlan: (((answer: () => Promise<Credential>, signal: AbortSignal | undefined) => Promise<unknown>) | undefined)[] = [];
/**
 * A fake server that keeps the account's wraps as the real one does, when a test asks for it ({@link keepWraps}):
 * `wraps` lists its passkeys and the signer wraps it holds; `roster-signer-save` keeps the first wrap per passkey and
 * answers `saved: false` to any later one (ON CONFLICT DO NOTHING). Like the real server (JSIGNER r6 review P3-E), it
 * refuses (409 `signer_mismatch`) a wrap whose signer public key differs from one it holds. Its next `lose` save
 * answers are lost (500) even though the save was kept, and its next `refuse` saves fail (500) and keep nothing. With
 * `late`, the next save answers 502 and is kept only when the save after it arrives: a commit that lands after the page
 * planned again.
 */
let server: {
  passkeys: unknown[]; signers: SignerWrap[]; lose: number; refuse?: number; late?: boolean; landing?: SignerWrap;
} | undefined;

/** A signer wrap as the fake {@link server} keeps it. */
type SignerWrap = { key_id: string; sealed: string; signer_public?: string };

/**
 * The stand-in for the signer WASM's public key (the unit suite ships placeholder vendor files): SHA-512 of the seed,
 * so one seed always gives one key and two seeds give two.
 */
async function standInPublicKey(seed: Uint8Array): Promise<Uint8Array> {
  return new Uint8Array(await crypto.subtle.digest("SHA-512", seed.slice()));
}

beforeEach(() => {
  installFakeIndexedDb();
  prompts = []; seeds = []; seen = []; answers = {}; savedWrap = undefined; getPlan = []; server = undefined;
  useSignerPublicKey(standInPublicKey);
  endRosterSetup();
});
afterEach(() => { useSetupClock(); useSignerPublicKey(); endRosterSetup(); });

/** base64url without padding. */
function b64url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

/** The bytes of a WebAuthn input. */
function bytesOf(input: BufferSource): Uint8Array<ArrayBuffer> {
  return input instanceof ArrayBuffer ? new Uint8Array(input) : new Uint8Array(input.buffer as ArrayBuffer, input.byteOffset, input.byteLength).slice();
}

/** The fake passkey's PRF: the all-zero (vault) input gives zeros, anything else its SHA-256. */
async function fakePrf(input: BufferSource | undefined): Promise<Uint8Array | undefined> {
  if (input === undefined) return undefined;
  const bytes = bytesOf(input);
  if (bytes.every((byte) => byte === 0)) return new Uint8Array(32);
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}

/** The PRF inputs of one evaluation: `first` and, when asked, `second`. */
type PrfInputs = { first?: BufferSource; second?: BufferSource };

/** The PRF inputs a prompt asked credential `keyId` for: `evalByCredential` when it names it, else `eval`. */
function inputsFor(options: Record<string, unknown>, keyId: string): PrfInputs | undefined {
  const prf = (options.extensions as { prf?: { eval?: PrfInputs; evalByCredential?: Record<string, PrfInputs> } } | undefined)?.prf;
  return prf?.evalByCredential?.[keyId] ?? prf?.eval;
}

/** The part of a passkey answer the sign-in sends to the server; its bytes are never checked here. */
class Assertion { clientDataJSON = new Uint8Array(1); authenticatorData = new Uint8Array(1); signature = new Uint8Array(1); userHandle = null; }
/** The fake passkey's attestation response at registration. */
class Attestation {
  clientDataJSON = new Uint8Array(1); attestationObject = new Uint8Array(1);
  /** The transports the fake passkey reports. */
  getTransports(): string[] { return ["internal"]; }
}
/** A fake passkey answer carrying fixed PRF outputs. */
class Credential {
  id = "key"; type = "public-key"; response: Assertion | Attestation = new Assertion();
  /** Keep the credential ID and the PRF outputs to report. */
  constructor(readonly rawId: Uint8Array, private readonly prf: Record<string, unknown>) {}
  /** The PRF outputs, as a browser reports them. */
  getClientExtensionResults(): Record<string, unknown> { return { prf: this.prf }; }
}
/** A fake new passkey (an attestation answer). */
class NewCredential extends Credential { override response = new Attestation(); }

/** A passkey answer from credential `rawId` with the PRF outputs for what `options` asked. */
async function answerFrom(Kind: typeof Credential, rawId: Uint8Array, options: Record<string, unknown>, created = false): Promise<Credential> {
  const asked = inputsFor(options, b64url(rawId));
  const first = await fakePrf(asked?.first);
  const second = await fakePrf(asked?.second);
  return new Kind(rawId, { ...(created ? { enabled: true } : {}), ...(first ? { results: { first, ...(second ? { second } : {}) } } : {}) });
}

/**
 * Run `body` against the fake server and passkey: `get` answers from the first credential the
 * prompt allows, else `getId`; `create` makes credential `createId`. Seeds drawn or opened are
 * recorded in `seeds`.
 */
async function withFakes<T>(body: () => Promise<T>, getId = new Uint8Array(16), createId = new Uint8Array(16)): Promise<T> {
  const names = ["PublicKeyCredential", "AuthenticatorAssertionResponse", "AuthenticatorAttestationResponse"] as const;
  const globals = globalThis as unknown as Record<string, unknown>;
  const saved = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name));
  const savedCredentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
  const original = globalThis.fetch;
  const random = crypto.getRandomValues;
  const decrypt = crypto.subtle.decrypt;
  globals.PublicKeyCredential = Credential; globals.AuthenticatorAssertionResponse = Assertion; globals.AuthenticatorAttestationResponse = Attestation;
  Object.defineProperty(navigator, "credentials", { configurable: true, value: {
    get: (options: { publicKey: Record<string, unknown>; signal?: AbortSignal }) => {
      prompts.push({ kind: "get", options: options.publicKey });
      // A prompt that names credentials is answered by the first it names, as a person picks the only one offered.
      const allowed = (options.publicKey.allowCredentials as { id: BufferSource }[] | undefined)?.[0]?.id;
      const answer = () => answerFrom(Credential, allowed ? bytesOf(allowed) : getId, options.publicKey);
      const planned = getPlan.shift();
      return planned ? planned(answer, options.signal) : answer();
    },
    create: (options: { publicKey: Record<string, unknown> }) => {
      prompts.push({ kind: "create", options: options.publicKey });
      return answerFrom(NewCredential, createId, options.publicKey, true);
    },
  } });
  crypto.getRandomValues = (<V extends ArrayBufferView | null>(array: V): V => {
    const out = random.call(crypto, array as never) as V;
    if (out instanceof Uint8Array && out.length === 64) seeds.push(out);
    return out;
  }) as typeof crypto.getRandomValues;
  crypto.subtle.decrypt = (async (...args: Parameters<SubtleCrypto["decrypt"]>) => {
    const plain = await decrypt.apply(crypto.subtle, args);
    // The seed `openSignerSeed` returns is a view of exactly this buffer, so wiping it shows here.
    if (plain.byteLength === 64) seeds.push(new Uint8Array(plain));
    return plain;
  }) as SubtleCrypto["decrypt"];
  globalThis.fetch = Object.assign(async (url: string | URL | Request, init?: RequestInit) => {
    const action = String(url).replace("/auth/", "");
    seen.push(action);
    if (action === "roster-signer-save") savedWrap = JSON.parse(String(init?.body)) as typeof savedWrap;
    if (server && action === "wraps") {
      return Response.json([...server.passkeys, ...server.signers.map((wrap) => ({
        kind: "roster_signer", key_id: wrap.key_id, wrap: { sealed: wrap.sealed, signer_public: wrap.signer_public },
      }))]);
    }
    if (server && action === "roster-signer-save") {
      if (server.landing) { server.signers.push(server.landing); delete server.landing; }
      const body = savedWrap as SignerWrap;
      if (server.signers.some((wrap) => wrap.signer_public !== body.signer_public)) {
        return Response.json({ error: "this account already has another roster signer", code: "signer_mismatch" }, { status: 409 });
      }
      if (server.refuse) { server.refuse -= 1; return new Response(null, { status: 500 }); }
      if (server.late) { server.late = false; server.landing = body; return new Response(null, { status: 502 }); }
      const fresh = !server.signers.some((wrap) => wrap.key_id === body.key_id);
      if (fresh) server.signers.push(body);
      if (server.lose > 0) { server.lose -= 1; return new Response(null, { status: 500 }); }
      return Response.json({ saved: fresh });
    }
    const answer = answers[action];
    if (typeof answer === "number") return new Response(null, { status: answer });
    return Response.json(answer ?? {});
  }, { preconnect: original.preconnect }) as typeof fetch;
  try {
    return await body();
  } finally {
    crypto.getRandomValues = random;
    crypto.subtle.decrypt = decrypt;
    globalThis.fetch = original;
    names.forEach((name, index) => { const was = saved[index]; if (was) Object.defineProperty(globalThis, name, was); else delete globals[name]; });
    if (savedCredentials) Object.defineProperty(navigator, "credentials", savedCredentials); else delete (navigator as unknown as Record<string, unknown>).credentials;
  }
}

/** The account-key envelope the fake passkey's vault output (zeros) opens (as in auth-announce.test.ts). */
async function accountEnvelope(keyId = KEY_ID, prfInput = VAULT_INPUT) {
  const salt = new Uint8Array(32);
  const aad = new TextEncoder().encode(`infraternal/keywrap/v1|${USER}|passkey`);
  const material = await crypto.subtle.importKey("raw", salt, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: aad }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12), additionalData: aad }, key, salt);
  return { kind: "passkey", key_id: keyId, prf_input: prfInput, wrap: {
    salt: "A".repeat(43), nonce: "A".repeat(16), ciphertext: Buffer.from(ciphertext).toString("base64url"),
  } };
}

/** A signer wrap of `seed` for passkey `keyId`, sealed exactly as a ceremony seals it (its salt, its input's output). */
async function signerWrap(seed: Uint8Array, keyId = KEY_ID, salt = crypto.getRandomValues(new Uint8Array(32))) {
  const input = await signerPrfInput(salt, USER, keyId);
  const prf = (await fakePrf(input))!;
  const sealed = await sealSignerSeed(prf, seed, USER, keyId, salt);
  return { entry: { kind: "roster_signer", key_id: keyId, wrap: { sealed: b64url(sealed) } }, input, salt };
}

/** Let answered fake requests, module loads and their promise chains run to the end. */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 5; turn += 1) await new Promise((done) => setTimeout(done, 0));
}

/** The answers of a sign-in that unlocks with `wraps`, plus `extra`. */
function signInAnswers(wraps: unknown[], extra: Record<string, unknown> = {}): void {
  Object.assign(answers, {
    "login-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA", extensions: { prf: { eval: { first: VAULT_INPUT } } } } } },
    "login-finish": { pending_transaction: "pending" },
    "unlock-session": { user_id: USER, session_incarnation: "next" },
    "unlock-finish": { ok: true },
    "roster-signer-save": { saved: true },
    logout: {},
    wraps,
    ...extra,
  });
}

/** Sign in against the fake server; returns the actions sent after the unlock. */
async function signIn(wraps: unknown[], extra: Record<string, unknown> = {}): Promise<string[]> {
  signInAnswers(wraps, extra);
  return withFakes(async () => {
    await loginWithPasskey("Browser");
    await rosterSignInSettled();
    // The setup check loads its module first; let it reach this fake server before it is put back.
    await settle();
    return seen.slice(seen.indexOf("unlock-finish") + 1);
  });
}

/** Sign out against a fake server. */
async function signOut(): Promise<void> {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => Response.json({})) as unknown as typeof fetch;
  try { await logout(); } finally { globalThis.fetch = original; }
}

/** Whether no prompt the page made asked any credential for a second PRF input or a per-credential one. */
function noSignerInputAsked(): boolean {
  return prompts.every(({ options }) => {
    const prf = (options.extensions as { prf?: { eval?: { second?: unknown }; evalByCredential?: unknown } } | undefined)?.prf;
    return prf?.eval?.second === undefined && prf?.evalByCredential === undefined;
  });
}

/** Whether every seed the page drew or opened is all zeros now. */
function allSeedsWiped(): boolean {
  return seeds.every((seed) => seed.every((byte) => byte === 0));
}

/** The answers that let a signed-in page add a passkey that `create` makes. */
const ADD_PASSKEY = {
  "login-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA", allowCredentials: [{ type: "public-key", id: KEY_ID }], extensions: { prf: { eval: { first: VAULT_INPUT } } } } } },
  "add-start": { ceremony: "add", user_id: USER, options: { publicKey: {
    challenge: "AAAA", rp: { id: "localhost", name: "infraternal" }, user: { id: "AAAA", name: "owner", displayName: "Owner" },
    extensions: { prf: { eval: { first: VAULT_INPUT } } },
  } } },
  "registration-finish": { ok: true },
};

test("a routine sign-in never asks for the signer input, never opens a wrap and holds no seed", async () => {
  const { entry } = await signerWrap(new Uint8Array(64).fill(9));
  const after = await signIn([await accountEnvelope(), entry]);
  expect(after).toEqual([]);
  expect(prompts).toHaveLength(1);
  expect(noSignerInputAsked()).toBe(true);
  // Only the account key (32 bytes) was decrypted; no 64-byte seed was opened or drawn.
  expect(seeds).toEqual([]);
  await signOut();
});

test("a server that asks for the signer input at sign-in, or hands the vault input back as the signer salt, is refused", async () => {
  const { entry, input } = await signerWrap(new Uint8Array(64).fill(9));
  // The swap: the sign-in's input (sent and stored) is this passkey's signer input.
  signInAnswers([await accountEnvelope(KEY_ID, b64url(input)), entry], {
    "login-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA", extensions: { prf: { eval: { first: b64url(input) } } } } } },
  });
  await expect(withFakes(() => loginWithPasskey("Browser"))).rejects.toThrow("Couldn't open your account");
  expect(seen).toContain("logout");
  expect(seeds).toEqual([]);

  // The vault input handed back as the signer salt: the wrap's salt is the passkey's vault input.
  seen = [];
  answers = {};
  const swapped = await signerWrap(new Uint8Array(64).fill(9), KEY_ID, new Uint8Array(32));
  signInAnswers([await accountEnvelope(), swapped.entry]);
  await expect(withFakes(() => loginWithPasskey("Browser"))).rejects.toThrow("Couldn't open your account");
  expect(seen).toContain("logout");
  expect(seeds).toEqual([]);
});

test("an admin's sign-in never asks for or signs a genesis, and with no anchor flags the D498 question", async () => {
  const { entry } = await signerWrap(new Uint8Array(64).fill(4));
  // The server would say a genesis is needed; a sign-in must not even ask. It has no roster at all
  // (the owner's page closed before its genesis finished), so the setup line shows.
  const admin = {
    "unlock-session": { user_id: USER, session_incarnation: "next", people_admin: true },
    "roster-genesis-start": { state: "needed", offer: "AQ" },
    "account-summary": { user_id: USER, session_incarnation: "next", role: "admin", passkeys: 1, recovery_set_up: true },
    roster: { available: false },
  };
  const after = await signIn([await accountEnvelope(), entry], admin);
  expect(after).not.toContain("roster-genesis-start");
  expect(after).not.toContain("roster-genesis-finish");
  expect(after).toContain("roster");
  expect(noSignerInputAsked()).toBe(true);
  expect(seeds).toEqual([]);
  expect(rosterAnchorMissing(USER)).toBe(true);
  await settle();
  expect(rosterSetupPhase()).toBe("unfinished");
  // Not the owner: the line has no action.
  expect(setupAction()).toBeUndefined();
  await signOut();
  expect(rosterAnchorMissing(USER)).toBe(false);
  expect(rosterSetupPhase()).toBe("none");

  // A server that has a roster (another admin's device made it) shows no line: that is D498 alone.
  await signIn([await accountEnvelope(), entry], { ...admin, roster: { available: true, genesis: null, changes: [] } });
  await settle();
  expect(rosterAnchorMissing(USER)).toBe(true);
  expect(rosterSetupPhase()).toBe("none");
  await signOut();

  // An account with a sealed anchor is not the D498 case.
  const withSealed = await signIn([await accountEnvelope(), entry, { kind: "roster_anchor", wrap: { sealed: "c2VhbGVk" } }], admin);
  expect(withSealed).not.toContain("roster-genesis-start");
  expect(rosterAnchorMissing(USER)).toBe(false);
  await signOut();
});

test("the owner's later sign-in signs nothing either: the line asks for the owner, with no action (D26 amended 2026-12-12)", async () => {
  const { entry } = await signerWrap(new Uint8Array(64).fill(4));
  const after = await signIn([await accountEnvelope(), entry], {
    "unlock-session": { user_id: USER, session_incarnation: "next", people_admin: true },
    "account-summary": { user_id: USER, session_incarnation: "next", role: "owner", passkeys: 1, recovery_set_up: true },
    "roster-genesis-start": { state: "needed", offer: "AQ" },
    roster: { available: false },
  });
  await settle();
  expect(rosterSetupPhase()).toBe("unfinished");
  expect(setupAction()).toBeUndefined();
  // The page no longer asks who the owner is: only the setup ceremony signs a genesis.
  expect(after).not.toContain("account-summary");
  expect(after).not.toContain("roster-genesis-start");
  expect(noSignerInputAsked()).toBe(true);
  expect(seeds).toEqual([]);

  // The line's press does nothing: no prompt, no request.
  prompts = []; seen = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(prompts).toEqual([]);
  expect(seen).toEqual([]);
  expect(rosterSetupPhase()).toBe("unfinished");
  await signOut();
});

test("a passkey without a wrap opens nothing in a ceremony while another passkey holds the seed", async () => {
  const other = await signerWrap(new Uint8Array(64).fill(9), NEW_KEY_ID);
  signInAnswers([await accountEnvelope(), other.entry], ADD_PASSKEY);
  await withFakes(() => addSecondPasskey(USER), new Uint8Array(16), new Uint8Array(16).fill(0x10));
  // The hook for the "use your other passkey" message (Q-U5PK2); no seed was opened or made, so none is wrapped.
  expect(signerOnOtherPasskey(USER)).toBe(true);
  expect(seen).not.toContain("roster-signer-save");
  expect(seeds).toEqual([]);
  await signOut();
  expect(signerOnOtherPasskey(USER)).toBe(false);
});

test("adding a passkey is a ceremony: the old passkey's tap answers its signer input, the new passkey its own, and the seed is wiped", async () => {
  const seed = new Uint8Array(64).fill(7);
  const old = await signerWrap(seed);
  signInAnswers([await accountEnvelope(), old.entry], ADD_PASSKEY);
  await withFakes(() => addSecondPasskey(USER), new Uint8Array(16), new Uint8Array(16).fill(0x10));
  // One tap answered both the account key's input and the old passkey's signer input.
  const tap = prompts.find(({ kind, options }) => kind === "get" && inputsFor(options, KEY_ID)?.second !== undefined);
  expect(tap).toBeDefined();
  expect(bytesOf(inputsFor(tap!.options, KEY_ID)!.second!)).toEqual(old.input);
  expect(b64url(bytesOf(inputsFor(tap!.options, KEY_ID)!.first!))).toBe(VAULT_INPUT);
  // The new passkey's wrap is sealed under its own input, bound to its own credential ID, and opens to the same seed.
  expect(savedWrap?.key_id).toBe(NEW_KEY_ID);
  const sealed = new Uint8Array(Buffer.from(savedWrap!.sealed!, "base64url"));
  const newInput = bytesOf(inputsFor(prompts.at(-1)!.options, NEW_KEY_ID)!.first!);
  expect(newInput).toEqual(await signerPrfInput(sealed.slice(0, 32), USER, NEW_KEY_ID));
  expect(await openSignerSeed((await fakePrf(newInput))!, sealed, USER, NEW_KEY_ID)).toEqual(seed);
  // It carries the account's one seed's public key, so the server keeps it beside the old wrap (JSIGNER r6 P3-E, D510).
  expect(savedWrap?.signer_public).toBe(b64url(await standInPublicKey(seed)));
  // Prompts: the old passkey's tap, the new passkey, and its signer input; the seed the tap opened is wiped.
  expect(prompts.map(({ kind }) => kind)).toEqual(["get", "create", "get"]);
  expect(seeds.length).toBeGreaterThan(0);
  expect(seeds.slice(0, 1).every((opened) => opened.every((byte) => byte === 0))).toBe(true);
  await signOut();
});

/**
 * Make the owner's account on the fake server answering `start` to every genesis start; `onWait`
 * runs at each quiet retry's wait (the setup clock is fake). Returns the setup phases seen. The
 * registration's answer leaves no setup pending, so the window is not bound to a token and the
 * card does not wait on it; {@link registerPendingOwner} is the server's D26 answer.
 */
async function registerAsOwner(start: unknown, onWait: (answers: Record<string, unknown>) => void = () => {}): Promise<SetupPhase[]> {
  Object.assign(answers, {
    "setup-start": { ceremony: "ceremony", user_id: USER, options: { publicKey: {
      challenge: "AAAA", rp: { id: "localhost", name: "infraternal" }, user: { id: "AAAA", name: "owner", displayName: "Owner" },
      extensions: { prf: { eval: { first: VAULT_INPUT } } },
    } } },
    "registration-finish": { ok: true },
    "roster-signer-save": { saved: true },
    "roster-genesis-start": start,
  });
  // The server's wraps right after registration: the new passkey (a test may say otherwise, or keep them for real).
  answers["wraps"] ??= [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }];
  let now = 0;
  useSetupClock({ now: () => now, wait: async (ms) => { now += ms; onWait(answers); } });
  const phases: SetupPhase[] = [];
  const stop = watchRosterSetup((phase) => { phases.push(phase); });
  try {
    await withFakes(async () => {
      await registerOwner("token", "owner", "Owner", async (_words, finish) => { await finish(); });
      await rosterSignInSettled();
      await ownerGenesisSettled();
    });
    return phases;
  } finally {
    stop();
  }
}

/** Moves the fake setup clock of the running {@link registerPendingOwner} on by `ms`, firing the timers it passes. */
let advanceSetupClock: (ms: number) => void = () => {};

/**
 * Make the owner's account on a fake server that keeps the setup pending with `life` seconds left on its token (D26
 * amended 2026-12-12), answering `start` to every genesis start. The fake clock's waits advance it, and so do the token
 * timer and each attempt's limit, which fire only once the clock reaches them. Returns the phases seen and how
 * `registerOwner` ended: the account ID, or its error.
 */
async function registerPendingOwner(
  start: unknown,
  life: number,
  onWait: (answers: Record<string, unknown>) => void = () => {},
): Promise<{ phases: SetupPhase[]; ended: string | AuthError; resolvedAfter: string[] }> {
  Object.assign(answers, {
    "setup-start": { ceremony: "ceremony", user_id: USER, options: { publicKey: {
      challenge: "AAAA", rp: { id: "localhost", name: "infraternal" }, user: { id: "AAAA", name: "owner", displayName: "Owner" },
      extensions: { prf: { eval: { first: VAULT_INPUT } } },
    } } },
    "registration-finish": { ok: true, setup_pending: true, setup_expires_in: life },
    "roster-signer-save": { saved: true },
    "roster-genesis-start": start,
  });
  let now = 0;
  // Timers due on the fake clock: each fires once a wait moves the clock past it.
  const timers: { at: number; fire: () => void; stop: AbortSignal }[] = [];
  const advance = (ms: number): void => {
    now += ms;
    for (const timer of timers.splice(0).sort((a, b) => a.at - b.at)) {
      if (timer.stop.aborted) continue;
      if (timer.at <= now) timer.fire(); else timers.push(timer);
    }
  };
  advanceSetupClock = advance;
  useSetupClock({
    now: () => now,
    wait: async (ms) => { advance(ms); onWait(answers); },
    expire: (ms, stop) => new Promise<void>((fire) => { timers.push({ at: now + ms, fire, stop }); }),
  });
  const phases: SetupPhase[] = [];
  const stop = watchRosterSetup((phase) => { phases.push(phase); });
  let ended: string | AuthError = "";
  let resolvedAfter: string[] = [];
  try {
    await withFakes(async () => {
      ended = await registerOwner("token", "owner", "Owner", async (_words, finish) => { await finish(); })
        .catch((error: unknown) => error as AuthError);
      resolvedAfter = [...seen];
      await rosterSignInSettled();
      await ownerGenesisSettled();
    });
    return { phases, ended, resolvedAfter };
  } finally {
    stop();
  }
}

test("the registration's answer gives the token's time left only for a pending setup", () => {
  expect(setupTokenLife({ ok: true })).toBeUndefined();
  expect(setupTokenLife(undefined)).toBeUndefined();
  expect(setupTokenLife({ ok: true, setup_pending: true, setup_expires_in: 1_200 })).toBe(1_200);
  // A pending setup with no usable time left has none: the page expires it at once rather than guessing.
  expect(setupTokenLife({ ok: true, setup_pending: true })).toBe(0);
  expect(setupTokenLife({ ok: true, setup_pending: true, setup_expires_in: -5 })).toBe(0);
  expect(setupTokenLife({ ok: true, setup_pending: true, setup_expires_in: "1200" })).toBe(0);
});

test("a pending setup holds the card until the genesis finishes, then opens the app (D26 amended 2026-12-12)", async () => {
  const { phases, ended, resolvedAfter } = await registerPendingOwner({ state: "exists" }, 1_800);
  expect(ended).toBe(USER);
  // The account came back only after the genesis: before it, the pending session reaches nothing else.
  expect(resolvedAfter).toEqual(["setup-start", "registration-finish", "roster-signer-save", "roster-genesis-start"]);
  expect(phases).toEqual(["none", "finishing", "none"]);
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  await signOut();
});

test("a pending setup the server refuses for good ends with the expired message and no seed (D26 amended 2026-12-12)", async () => {
  // 401: the setup token went (expired, or replaced by a new one), so the pending account went with it.
  const { phases, ended } = await registerPendingOwner(401, 1_800);
  expect(ended).toBeInstanceOf(AuthError);
  expect((ended as AuthError).message).toBe(SETUP_EXPIRED);
  expect((ended as AuthError).code).toBe("setup_unfinished");
  expect(phases).toEqual(["none", "finishing", "expired"]);
  expect(seen.filter((action) => action === "roster-genesis-start")).toHaveLength(1);
  expect(setupAction()).toBeUndefined();
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  await signOut();
});

test("a pending setup's quiet retries stop at the token's end, not after ten minutes, and offer no Finish setup", async () => {
  // Two minutes left on the token: well inside the ten-minute window.
  const { phases, ended } = await registerPendingOwner({ state: "unavailable" }, 120);
  expect((ended as AuthError).code).toBe("setup_unfinished");
  expect(phases).toEqual(["none", "finishing", "expired"]);
  expect(phases).not.toContain("stopped");
  const attempts = seen.filter((action) => action === "roster-genesis-start").length;
  // Waits of 2, 4, 8, 16, 30 and 30 s fit in 120 s; a ten-minute window would have made 23 attempts.
  expect(attempts).toBeGreaterThan(1);
  expect(attempts).toBeLessThan(10);
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  await signOut();
});

test("with the token still live after ten minutes, Finish setup is offered until the token's end, then the expired message", async () => {
  const life = SETUP_GIVE_UP_MS / 1000 + 300;
  const registered = registerPendingOwner({ state: "unavailable" }, life);
  // The card waits; the window gives up at ten minutes with five left on the token.
  for (let tries = 0; tries < 200 && rosterSetupPhase() !== "stopped"; tries += 1) await settle();
  expect(rosterSetupPhase()).toBe("stopped");
  expect(setupAction()).toBe("Finish setup");
  // The token's end comes with no press: the offer goes and the line says so; the card's wait ends.
  advanceSetupClock(300_000);
  const { phases, ended } = await registered;
  expect(phases).toEqual(["none", "finishing", "stopped", "expired"]);
  expect((ended as AuthError).code).toBe("setup_unfinished");
  expect(setupAction()).toBeUndefined();
  await signOut();
});

/** The owner's new seed: the one 64-byte array drawn at random during registration. */
function ownerSeed(): Uint8Array {
  expect(seeds).toHaveLength(1);
  return seeds[0]!;
}

test("the owner's new account is a setup ceremony: its own signer input, then the genesis, then the seed is wiped", async () => {
  const phases = await registerAsOwner({ state: "exists" });
  expect(seen).toEqual(["setup-start", "registration-finish", "roster-signer-save", "roster-genesis-start"]);
  expect(phases).toEqual(["none", "finishing", "none"]);
  // The create asked only the vault input; the one extra authenticate asked only the new passkey's signer input.
  expect(prompts.map(({ kind }) => kind)).toEqual(["create", "get"]);
  expect(inputsFor(prompts[0]!.options, KEY_ID)?.second).toBeUndefined();
  const signerAsk = inputsFor(prompts[1]!.options, KEY_ID);
  expect(signerAsk?.second).toBeUndefined();
  const sealed = new Uint8Array(Buffer.from(savedWrap!.sealed!, "base64url"));
  expect(bytesOf(signerAsk!.first!)).toEqual(await signerPrfInput(sealed.slice(0, 32), USER, KEY_ID));
  // The save names the new seed's public key (JSIGNER r6 P3-E): the opened seed gives the same key.
  const opened = await openSignerSeed((await fakePrf(bytesOf(signerAsk!.first!)))!, sealed, USER, KEY_ID);
  expect(savedWrap?.signer_public).toBe(b64url(await standInPublicKey(opened)));
  opened.fill(0);
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  await signOut();
});

test("the owner's page asks again quietly while the server cannot make the roster yet, then wipes the seed", async () => {
  const phases = await registerAsOwner({ state: "unavailable" }, (next) => { next["roster-genesis-start"] = { state: "exists" }; });
  expect(seen.filter((action) => action === "roster-genesis-start")).toHaveLength(2);
  expect(phases).toEqual(["none", "finishing", "none"]);
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  await signOut();
});

test("a window that gives up wipes the seed; Finish setup asks for a fresh authenticate with the signer input", async () => {
  const phases = await registerAsOwner({ state: "unavailable" });
  expect(phases).toEqual(["none", "finishing", "stopped"]);
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  expect(setupAction()).toBe("Finish setup");
  const signerInput = bytesOf(inputsFor(prompts[1]!.options, KEY_ID)!.first!);

  answers["roster-genesis-start"] = { state: "exists" };
  prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(prompts.map(({ kind }) => kind)).toEqual(["get"]);
  expect(bytesOf(inputsFor(prompts[0]!.options, KEY_ID)!.first!)).toEqual(signerInput);
  expect(rosterSetupPhase()).toBe("none");
  // The seed opened for the new window is wiped too.
  expect(seeds).toHaveLength(2);
  expect(allSeedsWiped()).toBe(true);
  await signOut();
});

test("a final refusal stops the window at once and wipes the seed (review P3-3)", async () => {
  const phases = await registerAsOwner(403);
  expect(seen.filter((action) => action === "roster-genesis-start")).toHaveLength(1);
  expect(phases).toEqual(["none", "finishing", "none"]);
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  expect(rosterAnchorMissing(USER)).toBe(false);
  await signOut();
});

test("signing out mid-window stops it and wipes the seed", async () => {
  let signedOut = false;
  const phases = await registerAsOwner({ state: "unavailable" }, () => {
    if (!signedOut) { signedOut = true; endRosterSetup(); }
  });
  expect(phases).toEqual(["none", "finishing", "none"]);
  expect(seen.filter((action) => action === "roster-genesis-start")).toHaveLength(1);
  expect(ownerSeed().every((byte) => byte === 0)).toBe(true);
  await signOut();
});

test("only what a later attempt can get past is retried; another roster flags the D498 question (review P3-3)", () => {
  const mismatch = new Error("the server finished another roster than the one signed");
  mismatch.name = "RosterMismatchError";
  expect(failedAttempt(USER, mismatch)).toBe("stop");
  expect(rosterAnchorMissing(USER)).toBe(true);
  expect(failedAttempt(USER, new AuthError("signed out", 401))).toBe("stop");
  expect(failedAttempt(USER, new AuthError("refused", 403))).toBe("stop");
  expect(failedAttempt(USER, new Error("the server's genesis offer is incomplete"))).toBe("stop");
  expect(failedAttempt(USER, new UnreachableError())).toBe("retry");
  expect(failedAttempt(USER, new TypeError("Failed to fetch"))).toBe("retry");
  expect(failedAttempt(USER, new AuthError("starting", 503))).toBe("retry");
  expect(failedAttempt(USER, new AuthError("slow down", 429))).toBe("retry");
  // The K1 gate's own 503 is still retried, as `silent`, so the setup line can say why it waits (#801).
  expect(failedAttempt(USER, new AuthError("waiting", 503, undefined, "server_host_silent"))).toBe("silent");
});

test("the genesis start's server_host_silent 503 reaches failedAttempt with its code and the setup line's words (#801)", async () => {
  const original = globalThis.fetch;
  globalThis.fetch = Object.assign(async () => Response.json(
    { error: "the server's own device isn't answering", code: "server_host_silent" }, { status: 503 },
  ), { preconnect: original.preconnect }) as typeof fetch;
  let error: unknown;
  try { await post("roster-genesis-start", {}); } catch (caught) { error = caught; } finally { globalThis.fetch = original; }
  expect(error).toBeInstanceOf(AuthError);
  expect(error).toMatchObject({ status: 503, code: "server_host_silent", message: SETUP_HOST_SILENT });
  expect(failedAttempt(USER, error)).toBe("silent");
});

/** Make `roster-signer-save` answer `status` even where a helper assigns the fake server's answers afresh (a getter). */
function pinSaveAnswer(status: number): void {
  Object.defineProperty(answers, "roster-signer-save", { get: () => status, set: () => {}, enumerable: true, configurable: true });
}

test("a wrap whose save failed never signs: Finish setup makes and saves a fresh seed first (r4 review P2-1)", async () => {
  pinSaveAnswer(500);
  answers["roster"] = { available: false };
  // The server would offer a genesis to sign; with the save failing, nothing may reach it.
  const phases = await registerAsOwner({ state: "needed", offer: "AQ" });
  await withFakes(async () => { await settle(); await rosterSetupSettled(); await settle(); });
  // The save failed, so the page asked the server which wraps it holds (none) before offering Finish setup (r5 P3-A).
  expect(seen).toEqual(["setup-start", "registration-finish", "roster-signer-save", "wraps"]);
  expect(phases).toEqual(["none", "stopped"]);
  expect(setupAction()).toBe("Finish setup");
  const unsaved = savedWrap!.sealed!;
  expect(allSeedsWiped()).toBe(true);

  // Finish setup while the save still fails: a fresh seed under a fresh salt, its save refused, no genesis asked.
  seen = []; prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  // The server still holds no signer wrap, so a seed is made; its save fails, so the plan is drawn again.
  expect(seen).toEqual(["wraps", "roster-signer-save", "wraps"]);
  expect(savedWrap!.sealed).not.toBe(unsaved);
  const askedFirst = bytesOf(inputsFor(prompts[0]!.options, KEY_ID)!.first!);
  expect(askedFirst).not.toEqual(await signerPrfInput(new Uint8Array(Buffer.from(unsaved, "base64url")).slice(0, 32), USER, KEY_ID));
  expect(seeds).toHaveLength(2);
  expect(allSeedsWiped()).toBe(true);

  // Once the save goes through, the seed that signs is the one the server now stores, and it is saved first.
  Object.defineProperty(answers, "roster-signer-save", { value: { saved: true }, writable: true, enumerable: true, configurable: true });
  // The server cannot make the roster yet, so this window gives up and leaves Finish setup on the line.
  answers["roster-genesis-start"] = { state: "unavailable" };
  seen = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen.slice(0, 2)).toEqual(["wraps", "roster-signer-save"]);
  expect(seen.slice(2).length).toBeGreaterThan(0);
  expect(seen.slice(2).every((action) => action === "roster-genesis-start")).toBe(true);
  expect(setupAction()).toBe("Finish setup");
  // Three seeds drawn in all (registration, two Finish setups), every one wiped; the saved wrap opens a real seed.
  expect(seeds).toHaveLength(3);
  expect(allSeedsWiped()).toBe(true);
  const stored = new Uint8Array(Buffer.from(savedWrap!.sealed!, "base64url"));
  const salt = stored.slice(0, 32);
  const opened = await openSignerSeed((await fakePrf(await signerPrfInput(salt, USER, KEY_ID)))!, stored, USER, KEY_ID);
  expect(opened.some((byte) => byte !== 0)).toBe(true);
  opened.fill(0);

  // A later Finish setup opens that saved seed instead of making another: no new save.
  answers["roster-genesis-start"] = { state: "exists" };
  seen = []; prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["roster-genesis-start"]);
  expect(bytesOf(inputsFor(prompts[0]!.options, KEY_ID)!.first!)).toEqual(await signerPrfInput(salt, USER, KEY_ID));
  expect(rosterSetupPhase()).toBe("none");
  expect(allSeedsWiped()).toBe(true);
  await signOut();
});

/** A passkey prompt the browser refuses because it wants a fresh press. */
const refused = () => Promise.reject(new DOMException("The request is not allowed without a fresh press.", "NotAllowedError"));

test("a refused prompt right after create offers Continue, whose press makes, saves and signs with one seed (r4 review P3-2)", async () => {
  getPlan = [refused];
  const phases = await registerAsOwner({ state: "exists" });
  // No seed yet and nothing saved: the account exists, and the line asks for one more press.
  expect(seen).toEqual(["setup-start", "registration-finish", "wraps"]);
  expect(phases).toEqual(["none", "continue"]);
  expect(setupAction()).toBe(SETUP_CONTINUE);
  expect(seeds).toHaveLength(0);

  prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(prompts.map(({ kind }) => kind)).toEqual(["get"]);
  expect(seen.slice(3)).toEqual(["wraps", "roster-signer-save", "roster-genesis-start"]);
  expect(rosterSetupPhase()).toBe("none");
  expect(seeds).toHaveLength(1);
  expect(allSeedsWiped()).toBe(true);
  await signOut();
});

test("a prompt still open 10 s after it started is aborted, then Continue; its late answer opens nothing (r4 review P3-2)", async () => {
  let started: () => void = () => {};
  const asked = new Promise<void>((done) => { started = done; });
  let aborted = false;
  // A browser that leaves the prompt hanging, and answers only after it was aborted.
  getPlan = [(answer, signal) => {
    started();
    return new Promise((done) => { signal?.addEventListener("abort", () => { aborted = true; void answer().then(done); }, { once: true }); });
  }];
  jest.useFakeTimers();
  let registered: Promise<SetupPhase[]>;
  try {
    registered = registerAsOwner({ state: "exists" });
    await asked;
    jest.advanceTimersByTime(RIGHT_AFTER_CREATE_LIMIT_MS - 1);
    expect(aborted).toBe(false);
    jest.advanceTimersByTime(1);
    expect(aborted).toBe(true);
  } finally {
    jest.useRealTimers();
  }
  const phases = await registered;
  await withFakes(settle);
  expect(phases).toEqual(["none", "continue"]);
  expect(setupAction()).toBe(SETUP_CONTINUE);
  // The late answer was not used: no seed was made or opened from it, and nothing was saved.
  expect(seeds).toHaveLength(0);
  expect(seen).toEqual(["setup-start", "registration-finish", "wraps"]);

  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen.slice(3)).toEqual(["wraps", "roster-signer-save", "roster-genesis-start"]);
  expect(seeds).toHaveLength(1);
  expect(allSeedsWiped()).toBe(true);
  await signOut();
});

test("adding a passkey: a refused prompt for the new passkey's wrap waits for Continue with a held copy, wiped after (r4 review P3-2)", async () => {
  const seed = new Uint8Array(64).fill(7);
  const old = await signerWrap(seed);
  signInAnswers([await accountEnvelope(), old.entry], ADD_PASSKEY);
  // The old passkey's tap is answered; the prompt right after the new passkey is made is refused.
  getPlan = [undefined, refused];
  await withFakes(() => addSecondPasskey(USER), new Uint8Array(16), new Uint8Array(16).fill(0x10));
  expect(savedWrap).toBeUndefined();
  expect(rosterSetupPhase()).toBe("continue");
  expect(setupAction()).toBe(SETUP_CONTINUE);

  prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); }, new Uint8Array(16), new Uint8Array(16).fill(0x10));
  expect(prompts.map(({ kind }) => kind)).toEqual(["get"]);
  expect(savedWrap?.key_id).toBe(NEW_KEY_ID);
  const sealed = new Uint8Array(Buffer.from(savedWrap!.sealed!, "base64url"));
  const input = await signerPrfInput(sealed.slice(0, 32), USER, NEW_KEY_ID);
  expect(bytesOf(inputsFor(prompts[0]!.options, NEW_KEY_ID)!.first!)).toEqual(input);
  expect(await openSignerSeed((await fakePrf(input))!, sealed, USER, NEW_KEY_ID)).toEqual(seed);
  expect(rosterSetupPhase()).toBe("none");
  await signOut();
});

test("an unpressed Continue drops its held seed copy once its hold ends (r4 review P3-2)", async () => {
  const seed = new Uint8Array(64).fill(7);
  const old = await signerWrap(seed);
  let now = 0;
  const holds: number[] = [];
  let expire: () => void = () => {};
  useSetupClock({ now: () => now, wait: async () => {}, expire: (ms) => { holds.push(ms); return new Promise<void>((done) => { expire = done; }); } });
  signInAnswers([await accountEnvelope(), old.entry], ADD_PASSKEY);
  getPlan = [undefined, refused];
  // The copy the step holds is the one 64-byte `slice` of the seed made while it waits: watch slices of it.
  const held: Uint8Array[] = [];
  const slice = Uint8Array.prototype.slice;
  Uint8Array.prototype.slice = function (this: Uint8Array, ...args: [number?, number?]) {
    const out = slice.apply(this, args);
    if (out.length === 64 && out.every((byte) => byte === 7)) held.push(out);
    return out;
  };
  try {
    await withFakes(() => addSecondPasskey(USER), new Uint8Array(16), new Uint8Array(16).fill(0x10));
  } finally {
    Uint8Array.prototype.slice = slice;
  }
  expect(rosterSetupPhase()).toBe("continue");
  expect(holds).toEqual([SETUP_CONTINUE_HOLD_MS]);
  expect(held.length).toBeGreaterThan(0);
  expect(held.some((copy) => copy.some((byte) => byte !== 0))).toBe(true);
  expire();
  await settle();
  expect(held.every((copy) => copy.every((byte) => byte === 0))).toBe(true);
  expect(rosterSetupPhase()).toBe("none");
  expect(setupAction()).toBeUndefined();
  await signOut();
});

/** The seed `wrap` holds, opened as the fake passkey would open it (its salt's input, the fake PRF). */
async function seedOf(wrap: { key_id: string; sealed: string }): Promise<Uint8Array> {
  const sealed = new Uint8Array(Buffer.from(wrap.sealed, "base64url"));
  const input = await signerPrfInput(sealed.slice(0, 32), USER, wrap.key_id);
  return openSignerSeed((await fakePrf(input))!, sealed, USER, wrap.key_id);
}

test("a save the server kept but whose answer was lost is opened, not replaced, without a reload (r5 re-check P3-A)", async () => {
  server = { passkeys: [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }], signers: [], lose: 1 };
  answers["roster"] = { available: false };
  // The owner's first save is kept, but its answer is lost.
  const phases = await registerAsOwner({ state: "exists" });
  await withFakes(async () => { await settle(); await rosterSetupSettled(); await settle(); });
  expect(server.signers).toHaveLength(1);
  // The owner's own page offers Finish setup (`stopped`); a later sign-in never does (orch ruling 2026-12-12).
  expect(phases).toEqual(["none", "stopped"]);
  expect(setupAction()).toBe("Finish setup");

  // The ceremony asked the server before offering Finish setup, so the one press opens the kept seed and signs.
  seen = []; prompts = [];
  const kept = await seedOf(server.signers[0]!);
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(prompts.map(({ kind }) => kind)).toEqual(["get"]);
  const sealed = new Uint8Array(Buffer.from(server.signers[0]!.sealed, "base64url"));
  expect(bytesOf(inputsFor(prompts[0]!.options, KEY_ID)!.first!)).toEqual(await signerPrfInput(sealed.slice(0, 32), USER, KEY_ID));
  expect(seen).toEqual(["roster-genesis-start"]);
  expect(server.signers).toHaveLength(1);
  expect(rosterSetupPhase()).toBe("none");
  // The seed that signed was the kept one: it was opened (and wiped) in this press, and no new seed was drawn.
  expect(seeds.filter((seed) => seed.length === 64)).toHaveLength(2);
  expect(allSeedsWiped()).toBe(true);
  expect(kept.some((byte) => byte !== 0)).toBe(true);
  kept.fill(0);
  await signOut();
});

test("a lost save answer mid-page: the next press opens the kept seed, with no reload (r5 re-check P3-A)", async () => {
  // Registration's prompt needed a press, so the first seed is made by Finish setup on this page.
  server = { passkeys: [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }], signers: [], lose: 0 };
  getPlan = [refused];
  await registerAsOwner({ state: "exists" });
  expect(setupAction()).toBe(SETUP_CONTINUE);
  // Press 1 makes the seed; the server keeps it but its answer is lost: nothing signs, and the plan is drawn again.
  server.lose = 1;
  seen = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["wraps", "roster-signer-save", "wraps"]);
  expect(server.signers).toHaveLength(1);
  // Press 2, same page: opens the kept seed (no new seed, no new save) and signs.
  seen = []; prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["roster-genesis-start"]);
  expect(server.signers).toHaveLength(1);
  expect(rosterSetupPhase()).toBe("none");
  expect(allSeedsWiped()).toBe(true);
  await signOut();
});

// r5 re-check P3-B's two-passkey retry needs a later sign-in that offers Finish setup. With D26 as amended a pending
// setup account has one passkey and cannot sign in, and no sign-in offers Finish setup, so that path is gone; the server
// now refuses a second seed outright (JSIGNER r6 review P3-E), tested below and in the server's roster_genesis tests.

test("a press that finds the server now holds a signer wrap makes no seed, and the next press opens it (r5 re-check P3-B)", async () => {
  // The owner's page: the registration's save never reached the server, so the page offers Finish setup.
  server = { passkeys: [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }], signers: [], lose: 0, refuse: 1 };
  answers["roster"] = { available: false };
  await registerAsOwner({ state: "exists" });
  await withFakes(async () => { await settle(); await rosterSetupSettled(); await settle(); });
  expect(setupAction()).toBe("Finish setup");
  // Another tab of the same setup saved the account's seed after this page planned.
  const otherSeed = new Uint8Array(64).fill(9);
  const other = await signerWrap(otherSeed, KEY_ID);
  server.signers.push({
    key_id: KEY_ID, sealed: (other.entry.wrap as { sealed: string }).sealed, signer_public: b64url(await standInPublicKey(otherSeed)),
  });
  seen = []; seeds = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["wraps"]);
  expect(seeds).toHaveLength(0);
  expect(setupAction()).toBe("Finish setup");
  // The press says why it made nothing (r6 P3-F).
  expect(setupPressNote()).toBe(SETUP_PRESS_AGAIN);
  seen = []; prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  const allowed = (prompts[0]!.options.allowCredentials as { id: BufferSource }[]).map((credential) => b64url(bytesOf(credential.id)));
  expect(allowed).toEqual([KEY_ID]);
  expect(seen).toEqual(["roster-genesis-start"]);
  expect(server.signers).toHaveLength(1);
  await signOut();
});

test("a seed whose save committed after the page planned again is the one that signs; the server refuses a second (JSIGNER r6 review P3-E)", async () => {
  // The registration's save answers 502 and commits only when the next save arrives (R6-C).
  server = { passkeys: [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }], signers: [], lose: 0, late: true };
  answers["roster"] = { available: false };
  await registerAsOwner({ state: "exists" });
  await withFakes(async () => { await settle(); await rosterSetupSettled(); await settle(); });
  expect(setupAction()).toBe("Finish setup");
  expect(server.signers).toHaveLength(0);

  // Press 1: the server still lists no signer, so the page makes a second seed; the late save lands first, and the
  // server refuses the second seed's key. Nothing signs, and the page plans again from what the server now holds.
  seen = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["wraps", "roster-signer-save", "wraps"]);
  expect(server.signers).toHaveLength(1);
  const kept = server.signers[0]!;

  // Press 2 opens the seed the server kept and signs with it.
  seen = []; prompts = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["roster-genesis-start"]);
  expect(server.signers).toEqual([kept]);
  expect(rosterSetupPhase()).toBe("none");
  expect(allSeedsWiped()).toBe(true);
  await signOut();
});

test("signing out in this tab while the pressed Continue prompt is open wipes the held copy, and its late answer saves nothing (r5 re-check P3-C)", async () => {
  const seed = new Uint8Array(64).fill(7);
  const old = await signerWrap(seed);
  signInAnswers([await accountEnvelope(), old.entry], ADD_PASSKEY);
  getPlan = [undefined, refused];
  const held: Uint8Array[] = [];
  const slice = Uint8Array.prototype.slice;
  Uint8Array.prototype.slice = function (this: Uint8Array, ...args: [number?, number?]) {
    const out = slice.apply(this, args);
    if (out.length === 64 && out.every((byte) => byte === 7)) held.push(out);
    return out;
  };
  try {
    await withFakes(() => addSecondPasskey(USER), new Uint8Array(16), new Uint8Array(16).fill(0x10));
  } finally {
    Uint8Array.prototype.slice = slice;
  }
  expect(setupAction()).toBe(SETUP_CONTINUE);

  // The press opens a prompt that answers only after the person signed out in this tab. (Sign-out in another tab does
  // not reach this page's step; its time limit and page hide do, r6 P3-G.)
  let answerLate: () => void = () => {};
  let askedSignal: AbortSignal | undefined;
  getPlan = [(answer, signal) => { askedSignal = signal; return new Promise((done) => { answerLate = () => { void answer().then(done); }; }); }];
  prompts = [];
  savedWrap = undefined;
  await withFakes(async () => {
    const pressed = runSetupCeremony();
    expect(askedSignal).toBeDefined();
    // The prompt's own time limit is the step's (r6 P3-F): one value.
    expect(prompts.at(-1)!.options.timeout).toBe(SETUP_CONTINUE_PROMPT_MS);
    endRosterSetup();
    expect(askedSignal!.aborted).toBe(true);
    expect(held.every((copy) => copy.every((byte) => byte === 0))).toBe(true);
    answerLate();
    await pressed;
    await settle();
  }, new Uint8Array(16), new Uint8Array(16).fill(0x10));
  expect(savedWrap).toBeUndefined();
  expect(seen).not.toContain("roster-signer-save");
  await signOut();
});

test("a press that cannot reach the server makes nothing and says so; the next press goes on (r6 P3-F)", async () => {
  getPlan = [refused];
  await registerAsOwner({ state: "exists" });
  expect(setupAction()).toBe(SETUP_CONTINUE);
  answers["wraps"] = 503;
  seen = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["wraps"]);
  expect(seeds).toHaveLength(0);
  // The note names Finish setup, so the line now offers it, with the note in place of the usual words.
  expect(rosterSetupPhase()).toBe("stopped");
  expect(setupAction()).toBe("Finish setup");
  expect(setupPressNote()).toBe(SETUP_UNREACHABLE);

  answers["wraps"] = [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }];
  seen = [];
  await withFakes(async () => { await runSetupCeremony(); await rosterSetupSettled(); });
  expect(seen).toEqual(["wraps", "roster-signer-save", "roster-genesis-start"]);
  expect(rosterSetupPhase()).toBe("none");
  expect(setupPressNote()).toBeUndefined();
  expect(allSeedsWiped()).toBe(true);
  await signOut();
});

/** A join request's user code, for the Approve tap. */
const JOIN_CODE = "AbCdEfGhIjKlMnOp";

/**
 * The Approve tap of a join link (`approveJoinLinkTap`) against a fake server holding one signer wrap, with the clock
 * under the test's hand: `jump` says at which `Date.now()` read after the passkey prompt the deadline has passed (1: the
 * check right after the prompt; 2: the one before `device-approve-finish`). Returns what the tap threw and the seeds the
 * page opened.
 */
async function tapPastDeadline(jump: 1 | 2): Promise<{ failure: unknown; opened: Uint8Array[] }> {
  const realNow = Date.now;
  const start = realNow();
  const deadline = start + 60_000;
  let prompted = false;
  let reads = 0;
  // Timers don't run on a frozen page; only the clock moves. Each read after the prompt counts.
  Date.now = () => (prompted && ++reads >= jump ? deadline + 1 : start);
  const { entry } = await signerWrap(new Uint8Array(64).fill(9));
  Object.assign(answers, {
    session: { user_id: USER, username: "u", display_name: "U", device: "Browser", fresh: 0 },
    wraps: [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }, entry],
    "device-approve-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA" } } },
    "device-approve-finish": { ok: true },
  });
  getPlan = [async (answer) => {
    const credential = await answer();
    prompted = true;
    return credential;
  }];
  try {
    const failure = await withFakes(() => approveJoinLinkTap(JOIN_CODE, undefined, deadline).catch((error: unknown) => error));
    return { failure, opened: seeds.filter((seed) => seed.length === 64) };
  } finally {
    Date.now = realNow;
  }
}

test("a passkey prompt that resolves past the join link's deadline finishes nothing and opens no seed", async () => {
  const { failure, opened } = await tapPastDeadline(1);
  expect(failure).toMatchObject({ status: 401 });
  expect(seen).toContain("device-approve-start");
  expect(seen).not.toContain("device-approve-finish");
  expect(opened).toHaveLength(0);
});

test("a deadline that passes while the seed opens sends no device-approve-finish, and the opened seed is zeroed", async () => {
  const { failure, opened } = await tapPastDeadline(2);
  expect(failure).toMatchObject({ status: 401 });
  expect(seen).not.toContain("device-approve-finish");
  expect(opened).toHaveLength(1);
  expect(opened[0]!.every((byte) => byte === 0)).toBe(true);
});

/**
 * Run the Approve tap with the clock jumping past the join link's deadline as soon as the fake server has answered
 * `action`, the way a page frozen while that request was in flight wakes up late (#801). Resolves with
 * what the tap threw.
 */
async function tapLateAfter(action: string): Promise<unknown> {
  const realNow = Date.now;
  const start = realNow();
  const deadline = start + 60_000;
  Date.now = () => (seen.includes(action) ? deadline + 1 : start);
  const { entry } = await signerWrap(new Uint8Array(64).fill(9));
  Object.assign(answers, {
    session: { user_id: USER, username: "u", display_name: "U", device: "Browser", fresh: 0 },
    wraps: [{ kind: "passkey", key_id: KEY_ID, prf_input: VAULT_INPUT, wrap: {} }, entry],
    "device-approve-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA" } } },
    "device-approve-finish": { ok: true },
  });
  try {
    return await withFakes(() => approveJoinLinkTap(JOIN_CODE, undefined, deadline).catch((error: unknown) => error));
  } finally {
    Date.now = realNow;
  }
}

test("a session check that answers past the join link's deadline asks for no wraps and starts nothing", async () => {
  const failure = await tapLateAfter("session");
  expect(failure).toMatchObject({ status: 401 });
  expect(seen).toContain("session");
  expect(seen).not.toContain("wraps");
  expect(seen).not.toContain("device-approve-start");
  expect(prompts).toHaveLength(0);
});

test("a device-approve-start that answers past the join link's deadline opens no passkey prompt", async () => {
  const failure = await tapLateAfter("device-approve-start");
  expect(failure).toMatchObject({ status: 401 });
  expect(seen).toContain("device-approve-start");
  expect(prompts).toHaveLength(0);
  expect(seen).not.toContain("device-approve-finish");
});
