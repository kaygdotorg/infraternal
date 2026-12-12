/** A passkey sign-in made from this page announces the new session's lifetime before that session is switched on (#706). */
import { expect, test } from "bun:test";
import { loginWithPasskey, rosterSignInSettled } from "./auth";
import { onSignedInAgain } from "./session-lifetime";

/** The account the fake server signs in. */
const USER = "11111111-1111-4111-8111-111111111111";

/** The part of a passkey answer the sign-in sends to the server. */
class Assertion { clientDataJSON = new Uint8Array(1); authenticatorData = new Uint8Array(1); signature = new Uint8Array(1); userHandle = null; }
/** A passkey answer that can provide the fixture PRF output. */
class Credential {
  /** Choose whether the assertion can unwrap the fixture envelope. */
  constructor(private readonly hasPrf: boolean) {}
  id = "key"; type = "public-key"; rawId = new Uint8Array(16); response = new Assertion();
  /** The browser asks for extension output; this passkey has none. */
  getClientExtensionResults(): Record<string, unknown> { return this.hasPrf ? { prf: { results: { first: new Uint8Array(32) } } } : {}; }
}

/** Build a real envelope for the fake authenticator's fixed PRF output. */
async function envelope() {
  const salt = new Uint8Array(32);
  const nonce = new Uint8Array(12);
  const aad = new TextEncoder().encode(`infraternal/keywrap/v1|${USER}|passkey`);
  const material = await crypto.subtle.importKey("raw", salt, "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt, info: aad },
    material,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const ciphertext = await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, additionalData: aad }, key, salt);
  return [{ kind: "passkey", key_id: "A".repeat(22), prf_input: "A".repeat(43), wrap: {
    salt: "A".repeat(43), nonce: "A".repeat(16), ciphertext: Buffer.from(ciphertext).toString("base64url"),
  } }];
}

test.each([false, true])("the announced lifetime follows the exact confirmation, including a lost reply (%s)", async (loseReply) => {
  const wraps = loseReply ? await envelope() : [];
  const names = ["PublicKeyCredential", "AuthenticatorAssertionResponse", "AuthenticatorAttestationResponse"] as const;
  const globals = globalThis as unknown as Record<string, unknown>;
  const saved = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name));
  const savedCredentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
  const original = globalThis.fetch;
  // This sign-in must not open whatever IndexedDB double an earlier file left behind: the roster pin's store would keep it
  // for the rest of the process, and a later file's own double would never see a request. A double whose open fails is
  // forgotten by the store, so nothing is kept.
  const savedIndexedDb = Object.getOwnPropertyDescriptor(globalThis, "indexedDB");
  globals.indexedDB = { open() { throw new Error("no storage in this test"); } };
  globals.PublicKeyCredential = Credential; globals.AuthenticatorAssertionResponse = Assertion; globals.AuthenticatorAttestationResponse = class {};
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { get: async () => new Credential(loseReply) } });
  const seen: string[] = [];
  const answers: Record<string, unknown> = {
    "login-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA", extensions: { prf: { eval: { first: "A".repeat(43) } } } } } },
    "login-finish": { pending_transaction: "pending" },
    "unlock-session": { user_id: USER, session_incarnation: "next" },
    wraps,
    logout: {},
  };
  let active = false;
  globalThis.fetch = Object.assign(async (url: string | URL | Request, init?: RequestInit) => {
    const action = String(url).replace("/auth/", ""); seen.push(action);
    if (action === "unlock-finish") {
      expect(JSON.parse(String(init?.body))).toEqual({ pending_transaction: "pending" });
      if (!active) {
        active = true;
        throw new Error("activation committed but the reply was lost");
      }
      return Response.json({ ok: true });
    }
    return Response.json(answers[action]);
  }, { preconnect: original.preconnect }) as typeof fetch;
  const off = onSignedInAgain(
    (next) => { seen.push(`announced ${next.userId} ${next.incarnation}`); },
    (next) => { seen.push(`retracted ${next.userId} ${next.incarnation}`); },
  );
  try {
    const start = ["login-start", "login-finish", "unlock-session", `announced ${USER} next`, "wraps"];
    if (loseReply) {
      await expect(loginWithPasskey("Browser")).resolves.toBe(USER);
      // After activation, the account's first roster signer seed wrap is saved (#801 U5).
      await rosterSignInSettled();
      expect(seen).toEqual([...start, "unlock-finish", "unlock-finish", "roster-signer-save"]);
    } else {
      await expect(loginWithPasskey("Browser")).rejects.toThrow("Could not load your account");
      expect(seen).toEqual([...start, `retracted ${USER} next`, "logout"]);
    }
  } finally {
    // A sign-in that succeeds hands the roster pin its key in the background (#580 JPIN). Let that hand-over and the sealing
    // it starts finish against this test's failing storage, so neither runs on into the next test file.
    await rosterSignInSettled();
    await (await import("./roster-anchor.on-demand")).sealingSettled();
    if (savedIndexedDb) Object.defineProperty(globalThis, "indexedDB", savedIndexedDb); else delete globals.indexedDB;
    off(); globalThis.fetch = original;
    names.forEach((name, index) => { const was = saved[index]; if (was) Object.defineProperty(globalThis, name, was); else delete globals[name]; });
    if (savedCredentials) Object.defineProperty(navigator, "credentials", savedCredentials); else delete (navigator as unknown as Record<string, unknown>).credentials;
  }
});
