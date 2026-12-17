/** Performs passkey recovery with browser-only wrapping [23,25,D113]. */
import { mnemonicToEntropy } from "@scure/bip39";
import { wordlist } from "@scure/bip39/wordlists/english.js";
import { AuthError, recoveryAuth as auth, type AuthStart, type Wrap } from "./auth";

// Resumed deadlines can exceed a day after rollback; cap by the 48-hour
// recovery capability policy, rather than the original 24-hour start delay.
const MAX_RECOVERY_WAIT_SECONDS = 48 * 60 * 60;

export interface RecoveryRequest { token: string; delay_seconds: number; ready_at: number }
export interface RecoveryStatus { ready: boolean; delay_seconds: number; ready_at: number }

/** Checks that the server's recovery wait duration and ready timestamp fall within policy bounds. */
function validateWait(result: Pick<RecoveryRequest, "delay_seconds" | "ready_at">): void {
  if (!Number.isSafeInteger(result.delay_seconds) || result.delay_seconds < 0 || result.delay_seconds > MAX_RECOVERY_WAIT_SECONDS || !Number.isSafeInteger(result.ready_at) || result.ready_at <= 0) {
    throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  }
}

/** Reads the existing capability; polling cannot start recovery or rotate its bearer. */
export async function getRecoveryStatus(token: string): Promise<RecoveryStatus> {
  const result = await auth.post<RecoveryStatus>("recovery-status", { token });
  validateWait(result);
  if (typeof result.ready !== "boolean" || result.ready !== (result.delay_seconds === 0)) {
    throw new AuthError("Received an invalid response from the server. Reload the page or update the server.");
  }
  return result;
}

/** Starts recovery with an optional HttpOnly session; the server alone chooses the delay. */
export async function startRecovery(username: string, words: string): Promise<RecoveryRequest> {
  const derived = await auth.recoverySecrets(words);
  let result: RecoveryRequest;
  try {
    result = await auth.post<RecoveryRequest>("recovery-resume", { username, verifier: derived.verifier });
  } finally { derived.wrap.fill(0); }
  auth.requiredString(result.token, "recovery token");
  validateWait(result);
  return result;
}

/** Creates a replacement passkey, then pauses before committing until rotated words are saved. */
export async function replacePasskey(token: string, words: string,
  showWords: (words: string, finish: () => Promise<void>) => Promise<void>,
): Promise<{ userId: string; displayName: string }> {
  const start = await auth.post<AuthStart & { old_recovery_wrap: Wrap }>("recovery-ready", { token });
  const userId = auth.canonicalUuid(start.user_id, "recovery user id");
  const oldEntropy = mnemonicToEntropy(words, wordlist);
  let nextEntropy: Uint8Array | undefined, dek: Uint8Array | undefined, prf: Uint8Array | undefined, input: Uint8Array | undefined;
  try {
    const nextWords = await auth.generateRecoveryWords();
    if (oldEntropy.byteLength !== 32) throw new AuthError("Enter all 24 recovery words.");
    // Authenticate the old envelope before creating anything: replacement must retain the DEK.
    dek = await auth.unwrapRecoveryDek(words, start.old_recovery_wrap, userId);
    if (dek.byteLength !== 32) throw new AuthError("Could not open your account. Try again.");
    const options = auth.creationOptions(start.options.publicKey);
    input = auth.prfInputFrom(options);
    const created = await navigator.credentials.create({ publicKey: options });
    if (!(created instanceof PublicKeyCredential)) throw new AuthError("Passkey registration was cancelled.");
    if (auth.credentialOutputs(created).prf?.enabled !== true) {
      throw new AuthError("This passkey cannot be used here. Choose another passkey.");
    }
    prf = auth.prfFrom(created) ?? await auth.credentialPrf(created, options.rp.id, input);
    nextEntropy = mnemonicToEntropy(nextWords, wordlist);
    if (nextEntropy.byteLength !== 32) throw new AuthError("The new recovery key is invalid.");
    const passkeyWrap = await auth.wrapDek(prf, dek, userId, "passkey");
    const recovery = await auth.recoverySecrets(nextWords);
    let recoveryWrap: Wrap;
    try { recoveryWrap = await auth.wrapDek(recovery.wrap, dek, userId, "recovery"); }
    finally { recovery.wrap.fill(0); }
    let finishing: Promise<void> | undefined;
    await showWords(nextWords, () => {
      // Finish is one-shot. A failed ceremony must restart instead of resubmitting consumed proofs.
      finishing ??= auth.post<void>("registration-finish", {
        ceremony: start.ceremony, proof: auth.credentialProof(created),
        passkey_wrap: passkeyWrap, recovery_wrap: recoveryWrap, recovery_verifier: recovery.verifier,
      });
      return finishing;
    });
    return { userId, displayName: options.user.displayName };
  } finally {
    oldEntropy.fill(0); nextEntropy?.fill(0); dek?.fill(0); prf?.fill(0); input?.fill(0);
  }
}
