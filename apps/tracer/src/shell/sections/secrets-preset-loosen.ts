// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Changing this device's Secrets preset from a web tab (#830, D503, docs/design/secrets-unlock-presets.md "The loosening
 * confirmation").
 *
 * Asking more often is written at once. Asking less often needs a fresh passkey tap in this tab, and only while Secrets
 * is unlocked here:
 *
 * 1. {@link PresetChanger.beginLoosening} makes a single-use challenge: SHA-256 over a domain-separated encoding of
 *    `(kind, vault_id, from, to, nonce)` with a fresh 256-bit nonce ({@link looseningChallenge}). It lasts 120 seconds by
 *    both the monotonic and the wall clock, and the deadline is exclusive.
 * 2. {@link PresetChanger.confirmLoosening} consumes that challenge before anything is checked, asks the browser for an
 *    assertion over it with user verification required and no PRF, limited to this account's passkeys, and checks the
 *    answer on the page ({@link checkAssertion}), signature included, against the matched passkey's own public key
 *    (ES256 or RS256). No server call is made.
 * 3. Only then does it write, and only if the stored preset still equals `from` (`loosenPreset`).
 *
 * Any tightening cancels a pending loosening and one whose passkey prompt is still open, so a prompt left open cannot
 * loosen afterwards. One loosening runs at a time.
 *
 * **No public key, no loosening.** The check needs each passkey's public key. Nothing the tab fetches today carries one
 * (`/auth/wraps` lists only ids and key wraps), so with the page's own key source {@link PresetChanger.beginLoosening}
 * answers `unsupported`, asks for nothing, and the tab can only tighten. Checking flags without the signature was
 * rejected: a rogue authenticator can name an allowed credential id, set the presence and verification flags and sign
 * nothing (Neon on #830).
 *
 * What the check proves once keys are there, said plainly: a person at an unlocked tab cannot loosen it without the
 * passkey's private key. Until #801's pinned key list exists, the keys come from the server, and the server serves this
 * page's code anyway (D491), so a hostile server can still loosen this tab's preset; the paper accepts that. It is a
 * local guardrail, not a guard against the server.
 */
import { recoveryAuth } from "../../auth";
import type { KvStore } from "../../kv-store";
import { isLoosening, loosenPreset, presetStore, tightenPreset, type PresetWrite, type UnlockPreset } from "./secrets-preset";

/** The domain-separation tag every loosening challenge starts with. */
const CHALLENGE_DOMAIN = "infraternal/secrets/loosen/v1";

/** How long a loosening challenge lives, in milliseconds. At exactly this age it is refused. */
export const LOOSENING_LIFETIME_MS = 120_000;

/** The `kind` of a preset change in the challenge. A per-vault switch change will use its own kind. */
const PRESET_KIND = "preset";

/** WebAuthn authenticator-data flag bit: the person was present (UP). */
const FLAG_USER_PRESENT = 0x01;
/** WebAuthn authenticator-data flag bit: the person was verified (UV), by a PIN, a fingerprint or a face. */
const FLAG_USER_VERIFIED = 0x04;

/** The two clocks a deadline is checked against, so a test can move them. */
export interface LooseningClock {
  /** Monotonic milliseconds (`performance.now()`). */
  mono(): number;
  /** Wall-clock milliseconds (`Date.now()`). */
  wall(): number;
}

/** The COSE algorithms a passkey public key may use here: ES256 (P-256) and RS256 (RSA PKCS#1 v1.5 with SHA-256). */
export type PasskeyAlgorithm = -7 | -257;

/** One of the account's passkeys as the changer checks it: its credential id and, when the tab has it, its public key. */
export interface PasskeyKey {
  /** The credential id, as base64url. */
  readonly id: string;
  /** Its public key as SPKI bytes and COSE algorithm. Absent when the tab has none, which refuses loosening. */
  readonly publicKey?: { readonly alg: PasskeyAlgorithm; readonly spki: Uint8Array };
  /**
   * The relying party it was made for. A deployment may register passkeys on a parent domain rather than the page's
   * own host name (see `credentialPrf` in auth.ts), so the prompt asks for this and the check hashes this. Absent means
   * the page's host name.
   */
  readonly rpId?: string;
}

/** What the changer needs from the page; a test passes stand-ins. */
export interface PresetChangerDeps {
  /** The preset store (the tab's IndexedDB by default). */
  readonly store?: KvStore;
  /** True while Secrets is unlocked in this tab; loosening is refused otherwise. */
  readonly unlocked: () => boolean;
  /** This account's passkeys; by default their ids from `/auth/wraps`, which carry no public key. */
  readonly passkeys?: () => Promise<PasskeyKey[]>;
  /** The browser's credential store (`navigator.credentials`). */
  readonly credentials?: Pick<CredentialsContainer, "get">;
  /** This page's origin (`location.origin`). */
  readonly origin?: string;
  /** The relying party of a passkey whose record names none: this page's host name by default. */
  readonly rpId?: string;
  /** The clocks; the real ones by default. */
  readonly clock?: LooseningClock;
}

/** A loosening waiting for the person's passkey tap. Opaque: only the changer that made it can confirm it. */
export interface PendingLoosening {
  /** The preset being left. */
  readonly from: UnlockPreset;
  /** The looser preset asked for. */
  readonly to: UnlockPreset;
}

/**
 * How a change ended. `changed` stored it; `stale` found another preset stored and changed nothing; `locked` refused a
 * loosening because Secrets is locked in this tab; `unsupported` refused it because the tab has no passkey public key
 * to check a signature against; `cancelled` means the person dismissed the prompt, a tightening
 * cancelled it, or it was not the current one; `expired` means the challenge outlived its 120 seconds; `refused` means the
 * passkey answer did not pass the checks.
 */
export type PresetChange = PresetWrite | "locked" | "unsupported" | "cancelled" | "expired" | "refused";

/** Changes this device's preset: tightening at once, loosening behind a fresh passkey assertion. */
export interface PresetChanger {
  /** Moves to a preset that asks at least as often, with no prompt, and cancels any pending loosening. */
  tighten(to: UnlockPreset): Promise<PresetChange>;
  /**
   * Starts a loosening from `from` to `to`: checks that Secrets is unlocked, reads this account's passkeys and makes the
   * challenge. Resolves with `locked` when it is not unlocked, `unsupported` when no passkey has a public key to check,
   * and `cancelled` when a tightening, a cancel or a later start came while it was reading the passkeys: only the latest
   * start is ever installed. Call it before the person's confirming tap, so the tap can open the passkey prompt at once.
   */
  beginLoosening(from: UnlockPreset, to: UnlockPreset): Promise<PendingLoosening | "locked" | "unsupported" | "cancelled">;
  /** Asks for the passkey tap for `pending` and writes the looser preset when every check passes. Call it from the tap. */
  confirmLoosening(pending: PendingLoosening): Promise<PresetChange>;
  /** Drops a pending loosening (the person said no), and stops one whose prompt is open from writing. */
  cancelLoosening(): void;
}

/** The private state of a pending loosening. */
interface Pending extends PendingLoosening {
  /** The challenge bytes the assertion must sign. */
  readonly challenge: Uint8Array;
  /** The account's passkeys that have a public key, all of one relying party. */
  readonly allowed: readonly PasskeyKey[];
  /** That relying party: asked for in the prompt and checked in the answer. */
  readonly rpId: string;
  /** When it was made, on each clock. */
  readonly startMono: number;
  readonly startWall: number;
  /** Set by a tightening or a cancel while the prompt is open. */
  cancelled: boolean;
}

/** Big-endian 16-bit length followed by the UTF-8 bytes of `text`. Values longer than 65535 bytes are refused. */
function field(text: string): Uint8Array {
  const bytes = new TextEncoder().encode(text);
  if (bytes.length > 0xffff) throw new Error("challenge field too long");
  const out = new Uint8Array(2 + bytes.length);
  out[0] = bytes.length >> 8;
  out[1] = bytes.length & 0xff;
  out.set(bytes, 2);
  return out;
}

/**
 * The loosening challenge: SHA-256 of `"infraternal/secrets/loosen/v1" 0x00 || field(kind) || field(vault_id) ||
 * field(from) || field(to) || nonce`, where `field` is a 16-bit big-endian length and the UTF-8 bytes, and `nonce` is
 * exactly 32 bytes. `vault_id` is empty for a preset change. The tag keeps it apart from every other passkey challenge the
 * account signs; the lengths keep one field from running into the next.
 */
export async function looseningChallenge(kind: string, vaultId: string, from: string, to: string, nonce: Uint8Array): Promise<Uint8Array> {
  if (nonce.length !== 32) throw new Error("the nonce must be 32 bytes");
  const parts = [new TextEncoder().encode(CHALLENGE_DOMAIN), Uint8Array.of(0), field(kind), field(vaultId), field(from), field(to), nonce];
  const message = new Uint8Array(parts.reduce((sum, part) => sum + part.length, 0));
  let at = 0;
  for (const part of parts) { message.set(part, at); at += part.length; }
  return new Uint8Array(await crypto.subtle.digest("SHA-256", message));
}

/** What {@link checkAssertion} compares an assertion against. */
export interface AssertionExpectation {
  /** The challenge this page made. */
  readonly challenge: Uint8Array;
  /** This page's origin. */
  readonly origin: string;
  /** The relying party the assertion must be for. */
  readonly rpId: string;
  /** The account's passkeys; only one with a public key can pass. */
  readonly allowed: readonly PasskeyKey[];
}

/**
 * The raw 64-byte `r || s` of a DER ES256 signature (`SEQUENCE { INTEGER r, INTEGER s }`), which WebCrypto verifies.
 * Strict: short-form lengths only, no trailing bytes, each integer at most 32 bytes once its sign byte is dropped.
 * `undefined` for anything else.
 */
export function rawEs256Signature(der: Uint8Array): Uint8Array | undefined {
  if (der.length < 8 || der[0] !== 0x30 || der[1] !== der.length - 2 || der[1]! > 0x7f) return undefined;
  const out = new Uint8Array(64);
  let at = 2;
  for (const half of [0, 32]) {
    // Both header bytes must be there before either is read; a cut-off header is refused, not read as `undefined`.
    if (at + 2 > der.length || der[at] !== 0x02) return undefined;
    const length = der[at + 1]!;
    if (length < 1 || length > 33 || at + 2 + length > der.length) return undefined;
    let value = der.subarray(at + 2, at + 2 + length);
    if (value.length > 1 && value[0] === 0 && value[1]! < 0x80) return undefined; // not minimal
    if (value[0]! & 0x80) return undefined; // negative
    if (value[0] === 0 && value.length > 1) value = value.subarray(1);
    if (value.length > 32) return undefined;
    out.set(value, half + 32 - value.length);
    at += 2 + length;
  }
  return at === der.length ? out : undefined;
}

/** The smallest RS256 passkey modulus, in bits, whose signature counts: anything shorter can be factored or forged. */
const RSA_MIN_BITS = 2048;

/** True when `signature` by `key` covers `signed`. Any malformed key or signature is a `false`. */
async function verifySignature(key: NonNullable<PasskeyKey["publicKey"]>, signed: Uint8Array, signature: Uint8Array): Promise<boolean> {
  try {
    const spki = recoveryAuth.toArrayBuffer(key.spki);
    if (key.alg === -7) {
      const raw = rawEs256Signature(signature);
      if (!raw) return false;
      const publicKey = await crypto.subtle.importKey("spki", spki, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
      return await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, publicKey, recoveryAuth.toArrayBuffer(raw), recoveryAuth.toArrayBuffer(signed));
    }
    if (key.alg === -257) {
      const publicKey = await crypto.subtle.importKey("spki", spki, { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }, false, ["verify"]);
      // WebCrypto imports 512- and 1024-bit keys too; a signature by a key that small proves nothing (RSA_MIN_BITS).
      if ((publicKey.algorithm as RsaHashedKeyAlgorithm).modulusLength < RSA_MIN_BITS) return false;
      return await crypto.subtle.verify("RSASSA-PKCS1-v1_5", publicKey, recoveryAuth.toArrayBuffer(signature), recoveryAuth.toArrayBuffer(signed));
    }
    return false;
  } catch {
    return false;
  }
}

/**
 * True when `credential` is a passkey assertion for this loosening: one of the account's passkeys, `webauthn.get` over our
 * challenge from this origin and not from a cross-origin frame, for our relying party, with the person present and
 * verified, and signed over `authenticatorData || SHA-256(clientDataJSON)` by the public key of that same credential id.
 * Any missing or malformed part is a `false`, never a throw.
 */
export async function checkAssertion(credential: unknown, expected: AssertionExpectation): Promise<boolean> {
  try {
    const answer = credential as { rawId?: unknown; response?: { clientDataJSON?: unknown; authenticatorData?: unknown; signature?: unknown } } | null;
    if (!answer?.response) return false;
    const keyId = recoveryAuth.base64url(recoveryAuth.copyBytes(answer.rawId, "rawId"));
    // The key used is the one of the credential id the authenticator named, never another of the account's.
    const key = expected.allowed.find((passkey) => passkey.id === keyId)?.publicKey;
    if (!key) return false;
    const clientBytes = recoveryAuth.copyBytes(answer.response.clientDataJSON, "clientDataJSON");
    const client = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clientBytes)) as Record<string, unknown>;
    if (client.type !== "webauthn.get") return false;
    if (client.challenge !== recoveryAuth.base64url(expected.challenge)) return false;
    // Only an absent or a literal `false` crossOrigin is a top-level page; any other value, even "false" as text, is refused.
    if (client.origin !== expected.origin || (client.crossOrigin !== undefined && client.crossOrigin !== false)) return false;
    const data = recoveryAuth.copyBytes(answer.response.authenticatorData, "authenticatorData");
    if (data.length < 37) return false;
    const flags = data[32]!;
    if (!(flags & FLAG_USER_PRESENT) || !(flags & FLAG_USER_VERIFIED)) return false;
    const rpHash = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(expected.rpId)));
    if (!rpHash.every((byte, index) => data[index] === byte)) return false;
    const clientHash = new Uint8Array(await crypto.subtle.digest("SHA-256", recoveryAuth.toArrayBuffer(clientBytes)));
    const signed = new Uint8Array(data.length + clientHash.length);
    signed.set(data);
    signed.set(clientHash, data.length);
    return await verifySignature(key, signed, recoveryAuth.copyBytes(answer.response.signature, "signature"));
  } catch {
    return false;
  }
}

/**
 * The account's passkeys as the page can know them today: their ids from the same `/auth/wraps` answer sign-in reads,
 * with no public key, because no answer the tab fetches carries one. So loosening in a tab answers `unsupported` until
 * the vault manifest's pinned key list (#801) gives this a key source; no new server route is added for it.
 */
async function accountPasskeys(): Promise<PasskeyKey[]> {
  const wraps = await recoveryAuth.post<Array<{ kind?: unknown; key_id?: unknown }>>("wraps", {});
  return wraps.filter((wrap) => wrap.kind === "passkey" && typeof wrap.key_id === "string" && wrap.key_id).map((wrap) => ({ id: wrap.key_id as string }));
}

/** The real clocks. */
const realClock: LooseningClock = { mono: () => performance.now(), wall: () => Date.now() };

/**
 * True unless `pending` is younger than 120 seconds on both clocks and neither went backwards since it was made. Written
 * as the negation of what is allowed, so a clock that reads NaN (or anything else that compares false) is expired too.
 */
function expired(pending: Pending, clock: LooseningClock): boolean {
  const mono = clock.mono() - pending.startMono;
  const wall = clock.wall() - pending.startWall;
  return !(mono >= 0 && mono < LOOSENING_LIFETIME_MS && wall >= 0 && wall < LOOSENING_LIFETIME_MS);
}

/** Makes the changer for this tab. */
export function createPresetChanger(deps: PresetChangerDeps): PresetChanger {
  const store = deps.store ?? presetStore();
  const clock = deps.clock ?? realClock;
  /** The loosening waiting for its tap, if any. */
  let waiting: Pending | undefined;
  /** The loosening whose passkey prompt is open, if any. */
  let running: Pending | undefined;
  /**
   * Moves on every cancel and every start. A start that finds it moved after its awaits was overtaken (a tightening, a
   * cancel or a newer start) and installs nothing; this is what lets a tightening cancel a start still in flight.
   */
  let epoch = 0;

  const cancelLoosening = (): void => {
    epoch += 1;
    if (waiting) waiting.cancelled = true;
    if (running) running.cancelled = true;
    waiting = undefined;
  };

  return {
    async tighten(to) {
      cancelLoosening();
      return tightenPreset(to, store);
    },
    async beginLoosening(from, to) {
      if (!isLoosening(from, to)) throw new Error("not a loosening");
      if (!deps.unlocked()) return "locked";
      cancelLoosening();
      const mine = epoch;
      const keyed = (await (deps.passkeys ?? accountPasskeys)()).filter((passkey) => passkey.publicKey);
      if (!keyed.length) return "unsupported";
      // One prompt asks one relying party, so only the passkeys of the first one's are offered; the rest could not answer it.
      const rpOf = (passkey: PasskeyKey): string => passkey.rpId ?? deps.rpId ?? location.hostname;
      const rpId = rpOf(keyed[0]!);
      const allowed = keyed.filter((passkey) => rpOf(passkey) === rpId);
      const nonce = crypto.getRandomValues(new Uint8Array(32));
      const challenge = await looseningChallenge(PRESET_KIND, "", from, to, nonce);
      nonce.fill(0);
      if (epoch !== mine) { challenge.fill(0); return "cancelled"; }
      const pending: Pending = { from, to, challenge, allowed, rpId, startMono: clock.mono(), startWall: clock.wall(), cancelled: false };
      waiting = pending;
      return pending;
    },
    async confirmLoosening(handle) {
      const pending = handle as Pending;
      // Single use: the challenge is consumed before anything is checked, and only the current one counts.
      if (pending !== waiting || pending.cancelled || running) return "cancelled";
      waiting = undefined;
      if (expired(pending, clock)) return "expired";
      if (!deps.unlocked()) return "locked";
      if (!pending.allowed.length) return "refused";
      running = pending;
      try {
        let credential: Credential | null;
        try {
          credential = await (deps.credentials ?? navigator.credentials).get({
            publicKey: {
              challenge: recoveryAuth.toArrayBuffer(pending.challenge),
              rpId: pending.rpId,
              allowCredentials: pending.allowed.map((passkey) => ({ type: "public-key" as const, id: recoveryAuth.toArrayBuffer(recoveryAuth.decodeBase64url(passkey.id)) })),
              userVerification: "required",
              timeout: LOOSENING_LIFETIME_MS,
            },
          });
        } catch {
          return "cancelled";
        }
        if (pending.cancelled) return "cancelled";
        if (expired(pending, clock)) return "expired";
        if (!credential) return "cancelled";
        const ok = await checkAssertion(credential, {
          challenge: pending.challenge,
          origin: deps.origin ?? location.origin,
          rpId: pending.rpId,
          allowed: pending.allowed,
        });
        if (!ok) return "refused";
        if (pending.cancelled) return "cancelled";
        if (!deps.unlocked()) return "locked";
        return await loosenPreset(pending.from, pending.to, store);
      } finally {
        pending.challenge.fill(0);
        if (running === pending) running = undefined;
      }
    },
    cancelLoosening,
  };
}
