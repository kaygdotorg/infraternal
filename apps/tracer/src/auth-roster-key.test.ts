// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The roster pin gets its sealing key only after a passkey sign-in has been switched on
 * (#580 JPIN review P1.2, D449): nothing is stored for a sign-in that fails, and nothing is stored
 * or sent before the session is active.
 */
import { afterAll, expect, test } from "bun:test";
import { loginWithPasskey, logout, rosterSignInSettled } from "./auth";
import { installFakeIndexedDb } from "../test/fake-indexeddb";

/** Where storage requests are recorded: the running sign-in's event list. */
let events: string[] = [];
/** The `indexedDB` the process had before this file, put back once the file ends. */
const priorIndexedDb = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
// One database for the file: the roster module opens it once per page and keeps it.
installFakeIndexedDb((kind, key) => { if (kind !== "get") events.push(`idb ${kind} ${key}`); });
/**
 * Removes this file's double from the global so a later file that opens IndexedDB without installing its own gets the
 * process's real state (none under bun), not a database that records into this file's event list (#904).
 */
afterAll(() => {
  if (priorIndexedDb) Object.defineProperty(globalThis, "indexedDB", priorIndexedDb);
  else Reflect.deleteProperty(globalThis, "indexedDB");
});

/** The account the fake server signs in. */
const USER = "11111111-1111-4111-8111-111111111111";

/** The part of a passkey answer the sign-in sends to the server. */
class Assertion { clientDataJSON = new Uint8Array(1); authenticatorData = new Uint8Array(1); signature = new Uint8Array(1); userHandle = null; }
/** A passkey answer with the fixture PRF output, which unwraps the fixture envelope. */
class Credential {
  id = "key"; type = "public-key"; rawId = new Uint8Array(16); response = new Assertion();
  /** The fixture PRF output. */
  getClientExtensionResults(): Record<string, unknown> { return { prf: { results: { first: new Uint8Array(32) } } }; }
}

/** A real passkey envelope of a 32-byte account key for the fake authenticator's PRF output. */
async function envelope() {
  const salt = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  const aad = new TextEncoder().encode(`infraternal/keywrap/v1|${USER}|passkey`);
  const material = await crypto.subtle.importKey("raw", salt, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey({ name: "HKDF", hash: "SHA-256", salt, info: aad }, material, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, salt);
  return { kind: "passkey", key_id: "A".repeat(22), prf_input: "A".repeat(43), wrap: {
    salt: "A".repeat(43), nonce: "A".repeat(16), ciphertext: Buffer.from(ciphertext).toString("base64url"),
  } };
}

/**
 * Sign in against a fake server whose activation answers `activation`, recording requests and
 * storage writes in order; `then` runs afterwards with the same fakes in place.
 */
async function signIn(activation: "ok" | "refused", then?: () => Promise<void>): Promise<{ events: string[]; result: "resolved" | "rejected" }> {
  events = [];
  const names = ["PublicKeyCredential", "AuthenticatorAssertionResponse", "AuthenticatorAttestationResponse", "window"] as const;
  const globals = globalThis as unknown as Record<string, unknown>;
  const saved = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name));
  const savedCredentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
  const original = globalThis.fetch;
  globals.PublicKeyCredential = Credential; globals.AuthenticatorAssertionResponse = Assertion; globals.AuthenticatorAttestationResponse = class {};
  // No switch is set: every sign-in hands the roster pin its key (#893, the Developer switch is gone).
  globals.window = { localStorage: { getItem: () => null } };
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { get: async () => new Credential() } });
  const wraps = [await envelope()];
  const answers: Record<string, unknown> = {
    "login-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA", extensions: { prf: { eval: { first: "A".repeat(43) } } } } } },
    "login-finish": { pending_transaction: "pending" },
    "unlock-session": { user_id: USER },
    wraps,
    logout: {},
    session: { user_id: USER },
    "roster-anchor-save": { ok: true },
  };
  globalThis.fetch = Object.assign(async (url: string | URL | Request) => {
    const action = String(url).replace("/auth/", "");
    events.push(action);
    if (action === "unlock-finish") {
      return activation === "ok" ? Response.json({ ok: true }) : Response.json({ error: "refused" }, { status: 403 });
    }
    return Response.json(answers[action]);
  }, { preconnect: original.preconnect }) as typeof fetch;
  try {
    const result = await loginWithPasskey("Browser").then(() => "resolved" as const, () => "rejected" as const);
    await rosterSignInSettled();
    await (await import("./roster-anchor.on-demand")).sealingSettled();
    await then?.();
    return { events, result };
  } finally {
    globalThis.fetch = original;
    names.forEach((name, index) => { const was = saved[index]; if (was) Object.defineProperty(globalThis, name, was); else delete globals[name]; });
    if (savedCredentials) Object.defineProperty(navigator, "credentials", savedCredentials); else delete (navigator as unknown as Record<string, unknown>).credentials;
  }
}

test("the roster pin keeps its key only after the session is switched on", async () => {
  const { events, result } = await signIn("ok");
  expect(result).toBe("resolved");
  const activated = events.indexOf("unlock-finish");
  const stored = events.indexOf("idb put seal");
  expect(activated).toBeGreaterThan(-1);
  expect(stored).toBeGreaterThan(activated);
  expect(events.slice(0, activated).some((event) => event.startsWith("idb") || event === "roster-anchor-save")).toBe(false);
});

test("a sign-in whose activation is refused stores nothing for the roster pin", async () => {
  const { events, result } = await signIn("refused");
  expect(result).toBe("rejected");
  expect(events).toContain("unlock-finish");
  expect(events.filter((event) => event.startsWith("idb") || event === "roster-anchor-save")).toEqual([]);
});

test("sign-out deletes the roster pin's sealing key (#580 JPIN review P2.5)", async () => {
  const { events } = await signIn("ok", () => logout());
  const signedOut = events.lastIndexOf("logout");
  expect(events.slice(signedOut)).toEqual(["logout", "idb delete seal", "idb delete sealed-floor"]);
});
