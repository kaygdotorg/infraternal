// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The roster signer seed at passkey sign-in (#801 U5, Q5 (c), Q-U5KEY, G6): the passkey's own
 * wrap opens with the PRF output sign-in already has and the seed is held for the session; a
 * passkey without a wrap, while another passkey holds the seed, makes no second seed. Only the
 * page that has just made the owner's account asks for a roster genesis (review P2-3): an admin's
 * ordinary sign-in never asks or signs, and with no anchor anywhere it flags the D498 question (and
 * shows the unfinished-setup line when the server has no roster at all). The owner's page asks again
 * quietly while the genesis does not finish (review P2-B).
 */
import { beforeEach, expect, test } from "bun:test";
import { installFakeIndexedDb } from "../test/fake-indexeddb";
import { loginWithPasskey, logout, ownerGenesisSettled, registerOwner, rosterSignInSettled } from "./auth";
import { heldSignerSeed, rosterAnchorMissing, sealSignerSeed, signerOnOtherPasskey } from "./roster-signer";
import { rosterSetupPhase, type SetupPhase, useSetupClock, watchRosterSetup } from "./roster-setup";

// Every test starts on an empty browser database.
beforeEach(() => { installFakeIndexedDb(); });

/** The signed-in account. */
const USER = "11111111-1111-4111-8111-111111111111";
/** base64url of the fake passkey's 16 zero-byte credential ID. */
const KEY_ID = "A".repeat(22);

/** The fake passkey's assertion response; its bytes are never checked here. */
class Assertion { clientDataJSON = new Uint8Array(1); authenticatorData = new Uint8Array(1); signature = new Uint8Array(1); userHandle = null; }
/** A passkey whose PRF output is 32 zero bytes. */
class Credential {
  id = "key"; type = "public-key"; rawId = new Uint8Array(16); response = new Assertion();
  /** The PRF output the passkey returns at sign-in. */
  getClientExtensionResults(): Record<string, unknown> { return { prf: { results: { first: new Uint8Array(32) } } }; }
}

/** The account-key envelope the fake passkey opens (as in auth-announce.test.ts). */
async function accountEnvelope() {
  const salt = new Uint8Array(32);
  const aad = new TextEncoder().encode(`infraternal/keywrap/v1|${USER}|passkey`);
  const material = await crypto.subtle.importKey("raw", salt, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: aad }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12), additionalData: aad }, key, salt);
  return { kind: "passkey", key_id: KEY_ID, prf_input: "A".repeat(43), wrap: {
    salt: "A".repeat(43), nonce: "A".repeat(16), ciphertext: Buffer.from(ciphertext).toString("base64url"),
  } };
}

/** Sign in against a fake server answering `wraps` and `extra`; returns the actions sent after the unlock. */
async function signIn(wraps: unknown[], extra: Record<string, unknown> = {}): Promise<string[]> {
  const names = ["PublicKeyCredential", "AuthenticatorAssertionResponse", "AuthenticatorAttestationResponse"] as const;
  const globals = globalThis as unknown as Record<string, unknown>;
  const saved = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name));
  const savedCredentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
  const original = globalThis.fetch;
  globals.PublicKeyCredential = Credential; globals.AuthenticatorAssertionResponse = Assertion; globals.AuthenticatorAttestationResponse = class {};
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { get: async () => new Credential() } });
  const seen: string[] = [];
  const answers: Record<string, unknown> = {
    "login-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA", extensions: { prf: { eval: { first: "A".repeat(43) } } } } } },
    "login-finish": { pending_transaction: "pending" },
    "unlock-session": { user_id: USER, session_incarnation: "next" },
    "unlock-finish": { ok: true },
    "roster-signer-save": { saved: true },
    logout: {},
    wraps,
    ...extra,
  };
  globalThis.fetch = Object.assign(async (url: string | URL | Request) => {
    const action = String(url).replace("/auth/", "");
    seen.push(action);
    return Response.json(answers[action]);
  }, { preconnect: original.preconnect }) as typeof fetch;
  try {
    await loginWithPasskey("Browser");
    await rosterSignInSettled();
    // The setup check loads its module first; let it reach this fake server before it is put back.
    await settle();
    return seen.slice(seen.indexOf("unlock-finish") + 1);
  } finally {
    globalThis.fetch = original;
    names.forEach((name, index) => { const was = saved[index]; if (was) Object.defineProperty(globalThis, name, was); else delete globals[name]; });
    if (savedCredentials) Object.defineProperty(navigator, "credentials", savedCredentials); else delete (navigator as unknown as Record<string, unknown>).credentials;
  }
}

/** Sign out against a fake server, which also drops the held seed. */
async function signOut(): Promise<void> {
  const original = globalThis.fetch;
  globalThis.fetch = (async () => Response.json({})) as unknown as typeof fetch;
  try { await logout(); } finally { globalThis.fetch = original; }
}

test("this passkey's wrap opens the seed, which is held for the session and dropped at sign-out", async () => {
  const seed = new Uint8Array(64).fill(9);
  const sealed = await sealSignerSeed(new Uint8Array(32), seed, USER, KEY_ID);
  const after = await signIn([await accountEnvelope(), { kind: "roster_signer", key_id: KEY_ID, wrap: { sealed: Buffer.from(sealed).toString("base64url") } }]);
  expect(after).toEqual([]);
  expect(heldSignerSeed(USER)).toEqual(seed);
  await signOut();
  expect(heldSignerSeed(USER)).toBeUndefined();
});

test("a passkey without a wrap makes no second seed while another passkey holds one", async () => {
  const after = await signIn([await accountEnvelope(), { kind: "roster_signer", key_id: "B".repeat(22), wrap: { sealed: "x" } }]);
  expect(after).toEqual([]);
  expect(heldSignerSeed(USER)).toBeUndefined();
  // The hook for the "sign in with your other passkey" message (Q-U5PK2), cleared at sign-out.
  expect(signerOnOtherPasskey(USER)).toBe(true);
  await signOut();
  expect(signerOnOtherPasskey(USER)).toBe(false);
});

test("the account's first seed is saved before it is held", async () => {
  const after = await signIn([await accountEnvelope()]);
  expect(after).toEqual(["roster-signer-save"]);
  expect(heldSignerSeed(USER)?.length).toBe(64);
  await signOut();
});

test("a seed another device saved first for this passkey is not held", async () => {
  const after = await signIn([await accountEnvelope()], { "roster-signer-save": { saved: false } });
  expect(after).toEqual(["roster-signer-save"]);
  expect(heldSignerSeed(USER)).toBeUndefined();
});

test("an admin's sign-in never asks for or signs a genesis, and with no anchor flags the D498 question", async () => {
  installFakeIndexedDb();
  const seed = new Uint8Array(64).fill(4);
  const sealed = await sealSignerSeed(new Uint8Array(32), seed, USER, KEY_ID);
  const signerWrap = { kind: "roster_signer", key_id: KEY_ID, wrap: { sealed: Buffer.from(sealed).toString("base64url") } };
  // The server would say a genesis is needed; a sign-in must not even ask. It has no roster at all
  // (the owner's page closed before its genesis finished), so the setup line shows, with no Retry.
  const admin = {
    "unlock-session": { user_id: USER, session_incarnation: "next", people_admin: true },
    "roster-genesis-start": { state: "needed", offer: "AQ" },
    roster: { available: false },
  };
  const after = await signIn([await accountEnvelope(), signerWrap], admin);
  expect(after).not.toContain("roster-genesis-start");
  expect(after).not.toContain("roster-genesis-finish");
  expect(after).toContain("roster");
  expect(heldSignerSeed(USER)).toEqual(seed);
  expect(rosterAnchorMissing(USER)).toBe(true);
  await settle();
  expect(rosterSetupPhase()).toBe("unfinished");
  await signOut();
  expect(rosterAnchorMissing(USER)).toBe(false);
  expect(rosterSetupPhase()).toBe("none");

  // A server that has a roster (another admin's device made it) shows no line: that is D498 alone.
  await signIn([await accountEnvelope(), signerWrap], { ...admin, roster: { available: true, genesis: null, changes: [] } });
  await settle();
  expect(rosterAnchorMissing(USER)).toBe(true);
  expect(rosterSetupPhase()).toBe("none");
  await signOut();

  // An account with a sealed anchor is not the D498 case.
  const withSealed = await signIn([await accountEnvelope(), signerWrap, { kind: "roster_anchor", wrap: { sealed: "c2VhbGVk" } }], admin);
  expect(withSealed).not.toContain("roster-genesis-start");
  expect(rosterAnchorMissing(USER)).toBe(false);
  await signOut();
});

/** The fake passkey's attestation response at registration; its bytes are never checked here. */
class Attestation {
  clientDataJSON = new Uint8Array(1); attestationObject = new Uint8Array(1);
  /** The transports the fake passkey reports. */
  getTransports(): string[] { return ["internal"]; }
}
/** A new passkey with PRF enabled whose output is 32 zero bytes. */
class NewCredential {
  id = "key"; type = "public-key"; rawId = new Uint8Array(16); response = new Attestation();
  /** The PRF state the passkey returns at creation. */
  getClientExtensionResults(): Record<string, unknown> { return { prf: { enabled: true, results: { first: new Uint8Array(32) } } }; }
}

/** Let answered fake requests, module loads and their promise chains run to the end. */
async function settle(): Promise<void> {
  for (let turn = 0; turn < 5; turn += 1) await new Promise((done) => setTimeout(done, 0));
}

/**
 * Make the owner's account on a fake server answering `start` to every genesis start; `onWait`
 * runs at each quiet retry's wait (the setup clock is fake). Returns the actions sent and the
 * setup phases seen.
 */
async function registerAsOwner(start: unknown, onWait: (answers: Record<string, unknown>) => void = () => {}) {
  installFakeIndexedDb();
  const names = ["PublicKeyCredential", "AuthenticatorAssertionResponse", "AuthenticatorAttestationResponse"] as const;
  const globals = globalThis as unknown as Record<string, unknown>;
  const saved = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name));
  const savedCredentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
  const original = globalThis.fetch;
  globals.PublicKeyCredential = NewCredential; globals.AuthenticatorAssertionResponse = class {}; globals.AuthenticatorAttestationResponse = Attestation;
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { create: async () => new NewCredential() } });
  const seen: string[] = [];
  const answers: Record<string, unknown> = {
    "setup-start": { ceremony: "ceremony", user_id: USER, options: { publicKey: {
      challenge: "AAAA", rp: { id: "localhost", name: "infraternal" }, user: { id: "AAAA", name: "owner", displayName: "Owner" },
      extensions: { prf: { eval: { first: "A".repeat(43) } } },
    } } },
    "registration-finish": { ok: true },
    "roster-signer-save": { saved: true },
    "roster-genesis-start": start,
  };
  let now = 0;
  useSetupClock({ now: () => now, wait: async (ms) => { now += ms; onWait(answers); } });
  const phases: SetupPhase[] = [];
  const stop = watchRosterSetup((phase) => { phases.push(phase); });
  globalThis.fetch = Object.assign(async (url: string | URL | Request) => {
    const action = String(url).replace("/auth/", "");
    seen.push(action);
    return Response.json(answers[action] ?? {});
  }, { preconnect: original.preconnect }) as typeof fetch;
  try {
    await registerOwner("token", "owner", "Owner", async (_words, finish) => { await finish(); });
    await rosterSignInSettled();
    await ownerGenesisSettled();
    expect(heldSignerSeed(USER)?.length).toBe(64);
    return { seen, phases };
  } finally {
    stop();
    useSetupClock();
    globalThis.fetch = original;
    names.forEach((name, index) => { const was = saved[index]; if (was) Object.defineProperty(globalThis, name, was); else delete globals[name]; });
    if (savedCredentials) Object.defineProperty(navigator, "credentials", savedCredentials); else delete (navigator as unknown as Record<string, unknown>).credentials;
  }
}

test("the owner's new account page, and only it, asks for the roster genesis", async () => {
  const { seen, phases } = await registerAsOwner({ state: "exists" });
  expect(seen).toEqual(["setup-start", "registration-finish", "roster-signer-save", "roster-genesis-start"]);
  expect(phases).toEqual(["none", "finishing", "none"]);
  await signOut();
});

test("the owner's page asks again quietly while the server cannot make the roster yet, then the line goes", async () => {
  // The first start finds no keeper yet; by the first quiet retry the roster exists.
  const { seen, phases } = await registerAsOwner({ state: "unavailable" }, (answers) => { answers["roster-genesis-start"] = { state: "exists" }; });
  expect(seen.filter((action) => action === "roster-genesis-start")).toHaveLength(2);
  expect(phases).toEqual(["none", "finishing", "none"]);
  await signOut();
});
