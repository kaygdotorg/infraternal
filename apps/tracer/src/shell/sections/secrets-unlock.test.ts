// SPDX-License-Identifier: AGPL-3.0-only
/** The Secrets passkey unlock: which wrap it picks, what it asks the authenticator, and that the PRF output is zeroed (#830). */
import { expect, test } from "bun:test";
import type { StoredWrap } from "../../auth";
import { withPasskeyPrf } from "./secrets-unlock";

/** Unpadded base64url. */
const b64 = (bytes: Uint8Array): string => Buffer.from(bytes).toString("base64url");
/** Two passkeys of one account and its recovery wrap. */
const wraps: StoredWrap[] = [
  { kind: "recovery", key_id: "recovery", wrap: { salt: "r", nonce: "r", ciphertext: "r" } },
  { kind: "passkey", key_id: b64(new Uint8Array([1, 1])), wrap: { salt: "a", nonce: "a", ciphertext: "a" }, prf_input: b64(new Uint8Array(32).fill(7)) },
  { kind: "passkey", key_id: b64(new Uint8Array([2, 2])), wrap: { salt: "b", nonce: "b", ciphertext: "b" }, prf_input: b64(new Uint8Array(32).fill(9)) },
];

/** An authenticator that answers with passkey `id` and `prf` as its PRF output, and keeps what it was asked. */
function authenticator(id: number, prf: Uint8Array | undefined) {
  const asked: CredentialRequestOptions[] = [];
  return {
    asked,
    credentials: {
      get: async (options?: CredentialRequestOptions) => {
        asked.push(options!);
        return { rawId: new Uint8Array([id, id]).buffer, getClientExtensionResults: () => (prf ? { prf: { results: { first: prf.buffer } } } : {}) } as unknown as Credential;
      },
    },
  };
}

test("the tap opens the wrap of the passkey that answered, and the PRF output is zeroed after the call", async () => {
  const output = new Uint8Array(32).fill(5);
  const device = authenticator(2, output);
  let seen: { prf: Uint8Array; wrap: string } | undefined;
  await withPasskeyPrf((prf, wrap) => { seen = { prf, wrap }; expect([...prf]).toEqual(new Array(32).fill(5)); }, { wraps: async () => wraps, credentials: device.credentials });
  expect(JSON.parse(seen!.wrap)).toEqual({ salt: "b", nonce: "b", ciphertext: "b" });
  expect(seen!.prf.every((byte) => byte === 0)).toBe(true);
  expect(output.every((byte) => byte === 0)).toBe(true); // the browser's copy too, where the page can reach it
  const publicKey = device.asked[0]!.publicKey!;
  expect(publicKey.userVerification).toBe("required");
  expect(publicKey.allowCredentials!.map((entry) => [...new Uint8Array(entry.id as ArrayBuffer)])).toEqual([[1, 1], [2, 2]]);
  expect(Object.keys((publicKey.extensions as { prf: { evalByCredential: object } }).prf.evalByCredential)).toEqual([wraps[1]!.key_id, wraps[2]!.key_id]);
});

test("the PRF output is zeroed even when opening the wrap fails", async () => {
  let kept: Uint8Array | undefined;
  await expect(withPasskeyPrf((prf) => { kept = prf; throw new Error("does not open"); }, { wraps: async () => wraps, credentials: authenticator(1, new Uint8Array(32).fill(3)).credentials })).rejects.toThrow("does not open");
  expect(kept!.every((byte) => byte === 0)).toBe(true);
});

test("no passkey wrap, a passkey of another account, or no PRF output keeps Secrets locked", async () => {
  const never = () => { throw new Error("must not be called"); };
  await expect(withPasskeyPrf(never, { wraps: async () => [wraps[0]!], credentials: authenticator(1, new Uint8Array(32)).credentials })).rejects.toThrow("no passkey");
  await expect(withPasskeyPrf(never, { wraps: async () => wraps, credentials: authenticator(8, new Uint8Array(32)).credentials })).rejects.toThrow("Choose a passkey");
  await expect(withPasskeyPrf(never, { wraps: async () => wraps, credentials: authenticator(1, undefined).credentials })).rejects.toThrow("can't unlock");
});

test("a PRF input that does not decode still zeroes every input decoded before it (#830, P3)", async () => {
  const broken: StoredWrap[] = [wraps[1]!, { ...wraps[2]!, prf_input: "A" }];
  // Every zeroing fill of a 32-byte array: the decoded first input is one, whatever the order of the passkeys.
  const zeroed: number[] = [];
  const fill = Uint8Array.prototype.fill;
  Uint8Array.prototype.fill = function (this: Uint8Array, ...args: Parameters<Uint8Array["fill"]>) {
    if (args[0] === 0 && this.length === 32 && this.some((byte) => byte === 7)) zeroed.push(this.length);
    return fill.apply(this, args);
  } as typeof fill;
  try {
    await expect(withPasskeyPrf(() => {}, { wraps: async () => broken, credentials: authenticator(1, new Uint8Array(32)).credentials })).rejects.toThrow();
  } finally { Uint8Array.prototype.fill = fill; }
  expect(zeroed.length).toBeGreaterThan(0);
});

test("the PRF inputs by credential are a map with no prototype, so no key id can reach Object.prototype (#830, P3)", async () => {
  const device = authenticator(2, new Uint8Array(32).fill(5));
  await withPasskeyPrf(() => {}, { wraps: async () => wraps, credentials: device.credentials });
  const evalByCredential = (device.asked[0]!.publicKey!.extensions as { prf: { evalByCredential: object } }).prf.evalByCredential;
  expect(Object.getPrototypeOf(evalByCredential)).toBeNull();
});
