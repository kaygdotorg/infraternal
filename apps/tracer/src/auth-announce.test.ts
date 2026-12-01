/** A passkey sign-in made from this page announces the new session's lifetime before that session is switched on (#706). */
import { expect, test } from "bun:test";
import { loginWithPasskey } from "./auth";
import { onSignedInAgain } from "./session-lifetime";

/** The account the fake server signs in. */
const USER = "11111111-1111-4111-8111-111111111111";

/** The part of a passkey answer the sign-in sends to the server. */
class Assertion { clientDataJSON = new Uint8Array(1); authenticatorData = new Uint8Array(1); signature = new Uint8Array(1); userHandle = null; }
/** A passkey answer with no extension output, so the sign-in fails at its key step. */
class Credential {
  id = "key"; type = "public-key"; rawId = new Uint8Array(16); response = new Assertion();
  /** The browser asks for extension output; this passkey has none. */
  getClientExtensionResults(): Record<string, unknown> { return {}; }
}

test("this page's passkey sign-in announces the new lifetime before it switches it on, and takes it back when it fails", async () => {
  const names = ["PublicKeyCredential", "AuthenticatorAssertionResponse", "AuthenticatorAttestationResponse"] as const;
  const globals = globalThis as unknown as Record<string, unknown>;
  const saved = names.map((name) => Object.getOwnPropertyDescriptor(globalThis, name));
  const savedCredentials = Object.getOwnPropertyDescriptor(navigator, "credentials");
  const original = globalThis.fetch;
  globals.PublicKeyCredential = Credential; globals.AuthenticatorAssertionResponse = Assertion; globals.AuthenticatorAttestationResponse = class {};
  Object.defineProperty(navigator, "credentials", { configurable: true, value: { get: async () => new Credential() } });
  const seen: string[] = [];
  const answers: Record<string, unknown> = {
    "login-start": { ceremony: "ceremony", options: { publicKey: { challenge: "AAAA" } } },
    "login-finish": { pending_transaction: "pending" },
    "unlock-session": { user_id: USER, session_incarnation: "next" },
    // No stored envelope: the sign-in fails after the point under test, without any key material.
    wraps: [],
    logout: {},
  };
  globalThis.fetch = Object.assign(async (url: string | URL | Request) => {
    const action = String(url).replace("/auth/", ""); seen.push(action);
    return Response.json(answers[action]);
  }, { preconnect: original.preconnect }) as typeof fetch;
  const off = onSignedInAgain(
    (next) => { seen.push(`announced ${next.userId} ${next.incarnation}`); },
    (next) => { seen.push(`retracted ${next.userId} ${next.incarnation}`); },
  );
  try {
    await expect(loginWithPasskey("Browser")).rejects.toThrow("account key is unavailable");
    expect(seen).toEqual(["login-start", "login-finish", "unlock-session", `announced ${USER} next`, "wraps", `retracted ${USER} next`, "logout"]);
  } finally {
    off(); globalThis.fetch = original;
    names.forEach((name, index) => { const was = saved[index]; if (was) Object.defineProperty(globalThis, name, was); else delete globals[name]; });
    if (savedCredentials) Object.defineProperty(navigator, "credentials", savedCredentials); else delete (navigator as unknown as Record<string, unknown>).credentials;
  }
});
