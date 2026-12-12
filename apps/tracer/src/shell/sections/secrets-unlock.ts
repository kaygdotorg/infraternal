// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The passkey tap that unlocks Secrets on a signed-in page (#830, D419, contracts/keywrap.md).
 *
 * Sign-in already proved the person; this tap only brings back the account key. So it is not a new sign-in: no server
 * ceremony and no new session. The page reads the account's passkey wraps (`/auth/wraps`, as sign-in does), asks the
 * authenticator for an assertion over a random local challenge with the PRF extension, one PRF input per passkey
 * (`evalByCredential`), and hands the PRF output and the matching wrap to the vault module, which opens the account key
 * inside itself. Nothing the server could replay is made: a PRF output that does not open the wrap opens nothing.
 *
 * The PRF output lives in this page only for the one call and is zeroed after it, success or not; the account key never
 * reaches the page at all. The helpers are sign-in's own (`auth.ts`), so both read the authenticator the same way.
 */
import { AuthError, base64url, copyBytes, decodeBase64url, post, prfFrom, toArrayBuffer, type StoredWrap } from "../../auth";

/** What the unlock needs from the page, so a test can stand in for the server and the authenticator. */
export interface PasskeyUnlockDeps {
  /** Reads the account's wraps (`post("wraps", {})`). */
  readonly wraps: () => Promise<StoredWrap[]>;
  /** The browser's credential store (`navigator.credentials`). */
  readonly credentials: Pick<CredentialsContainer, "get">;
}

/** The page's own server and authenticator. */
const pageDeps = (): PasskeyUnlockDeps => ({ wraps: () => post<StoredWrap[]>("wraps", {}), credentials: navigator.credentials });

/**
 * Asks for the passkey tap and calls `use` with the PRF output and the matching passkey wrap (JSON), then zeroes the output.
 * @param use opens the account key; it must not keep `prf` (the vault module copies and wipes its own copy)
 * @throws AuthError when the account has no passkey wrap that can unlock, the person cancels, or the passkey gives no PRF output
 */
export async function withPasskeyPrf(use: (prf: Uint8Array, wrapJson: string) => void, deps: PasskeyUnlockDeps = pageDeps()): Promise<void> {
  const passkeys = (await deps.wraps()).filter((entry) => entry.kind === "passkey" && typeof entry.prf_input === "string" && entry.prf_input);
  if (!passkeys.length) throw new AuthError("This account has no passkey that can unlock Secrets.");
  /** Every PRF input, so they can be zeroed once the authenticator has answered. */
  const inputs: Uint8Array[] = [];
  // No prototype: key ids come from the server, and one named `__proto__` must stay a key, not replace the prototype.
  const evalByCredential = Object.create(null) as Record<string, { first: ArrayBuffer }>;
  let prf: Uint8Array | undefined;
  let assertion: PublicKeyCredential | null = null;
  try {
    // Inside the try: an input that does not decode still leaves every input decoded before it zeroed by `finally`.
    for (const entry of passkeys) {
      const input = decodeBase64url(entry.prf_input!);
      inputs.push(input);
      evalByCredential[entry.key_id] = { first: toArrayBuffer(input) };
    }
    assertion = await deps.credentials.get({
      publicKey: {
        // The challenge is never checked by anyone: the PRF output is the proof, and it is only good for opening the wrap.
        challenge: toArrayBuffer(crypto.getRandomValues(new Uint8Array(32))),
        allowCredentials: passkeys.map((entry) => ({ type: "public-key" as const, id: toArrayBuffer(decodeBase64url(entry.key_id)) })),
        userVerification: "required",
        extensions: { prf: { evalByCredential } } as AuthenticationExtensionsClientInputs,
      },
    }) as PublicKeyCredential | null;
    if (!assertion || typeof assertion.getClientExtensionResults !== "function") throw new AuthError("Secrets stay locked.");
    const keyId = base64url(copyBytes(assertion.rawId, "rawId"));
    const entry = passkeys.find((candidate) => candidate.key_id === keyId);
    if (!entry) throw new AuthError("Choose a passkey of this account.");
    prf = prfFrom(assertion);
    if (!prf) throw new AuthError("This passkey can't unlock Secrets. Try another passkey.");
    use(prf, JSON.stringify(entry.wrap));
  } finally {
    prf?.fill(0);
    wipeBrowserCopy(assertion);
    for (const input of inputs) input.fill(0);
    for (const value of Object.values(evalByCredential)) new Uint8Array(value.first).fill(0);
  }
}

/**
 * Zeroes the browser's own copy of the PRF output inside the assertion's extension results, as far as the page can reach
 * it: best effort, since a browser may hand out a fresh copy on each read or keep one the page cannot see.
 */
function wipeBrowserCopy(assertion: PublicKeyCredential | null): void {
  try {
    const first = (assertion?.getClientExtensionResults() as { prf?: { results?: { first?: unknown } } } | undefined)?.prf?.results?.first;
    if (first instanceof ArrayBuffer) new Uint8Array(first).fill(0);
    else if (ArrayBuffer.isView(first)) new Uint8Array(first.buffer, first.byteOffset, first.byteLength).fill(0);
  } catch { /* an assertion without readable results has nothing of ours to wipe */ }
}
