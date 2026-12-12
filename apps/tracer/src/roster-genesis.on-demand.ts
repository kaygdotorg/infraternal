// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The device side of the silent roster genesis (#801 U5, D449, D491; owner G6, K1).
 *
 * A deployment gets its signed roster the first time an admin signs in while it has none: right
 * after the owner's account is made, or on the next admin sign-in of a server that ran before
 * U5. There is no screen (G6). The server says whether a genesis is needed and offers its own
 * host, that host's possession proof and roles, with a keeper (`roster-genesis-start`); this
 * module signs that offer with the person's seed in WASM (`TabSigner`, which keeps only the
 * server's own host, checks its proof and refuses an offer without it; every other host re-joins
 * by link, join link §9) and sends it back (`roster-genesis-finish`). The server countersigns as
 * keeper and serves the roster.
 *
 * The server holds one start at a time and never replaces it. While another is pending it answers
 * `busy` with `retry_after` seconds; this module waits that long once and asks again.
 *
 * The anchor comes from this browser's own signature, never from the server's answer: the answer
 * only has to agree with it. It is kept here and sealed for the account, so the person's other
 * browsers adopt it at sign-in.
 *
 * A browser or account that already trusts a roster for this server never signs a second
 * genesis, whatever the server says: a server that "lost" its roster could otherwise have the
 * admin sign one with a keeper it controls. Starting over after a real reset is a deliberate
 * step (clearing site data, owner R1 (a) re-pair), not a server answer.
 *
 * Loaded only when an admin signs in (or makes an account) and has a seed. The signer
 * WebAssembly (`packages/browser-signer`, its own module apart from the mesh peer's) is fetched
 * only when the server says a genesis is needed, so ordinary sign-ins cost one small request and
 * never download it.
 */

import { loadBrowserSignerWasm, TabSigner } from "../../../packages/browser-signer/src/index";
import { post, recoveryAuth } from "./auth";

/**
 * What came of one attempt: nothing needed, no keeper on this server, made, held back, or still
 * busy after the one retry (the next admin sign-in tries again).
 */
export type GenesisResult = "exists" | "unavailable" | "made" | "held" | "busy";

/** The longest `retry_after` this module waits, in seconds: a little over the server's offer life. */
const MAX_RETRY_AFTER = 180;

/** The signed genesis the signer returns (the WASM `TabGenesis`). */
export interface SignedGenesis {
  /** Bytes for `roster-genesis-finish`. */
  bytes(): Uint8Array;
  /** The 108-byte anchor at generation zero. */
  anchor(): Uint8Array;
  /** How many offered hosts were left out. */
  set_aside(): number;
  /** Free the WASM object. */
  free(): void;
}

/** The signer the genesis uses (the WASM `TabSigner`); tests pass a stand-in. */
export interface GenesisSigner {
  /** Sign the encoded offer as an admin of the 16-byte account. */
  sign_genesis(offer: Uint8Array, account: Uint8Array): SignedGenesis;
  /** Free the WASM signer and its key. */
  free(): void;
}

/** The anchor storage this module uses (`roster-anchor.on-demand.ts`). */
export interface AnchorStore {
  localAnchor(): Promise<Uint8Array | undefined>;
  keepOwnGenesis(anchor: Uint8Array): Promise<boolean>;
  rememberRosterKey(base: CryptoKey, userId: string, sealed: string | undefined): Promise<void>;
}

/** What {@link makeRosterGenesis} needs. */
export interface GenesisOptions {
  /** The signed-in account. */
  userId: string;
  /** The person's 64-byte seed. Not kept; the caller wipes its copy. */
  seed: Uint8Array;
  /** The HKDF base of the account key, so the new anchor can be sealed for the account. */
  base?: CryptoKey | undefined;
  /** The account's sealed anchor from `wraps`, if it has one (then it already trusts a roster). */
  sealed?: string | undefined;
  /** Makes the signer; defaults to the WASM `TabSigner`. */
  makeSigner?: (seed: Uint8Array) => Promise<GenesisSigner>;
  /** The anchor storage; defaults to this origin's. */
  store?: AnchorStore;
  /** Waits the given milliseconds before the one retry after `busy`; tests pass a stand-in. */
  wait?: (ms: number) => Promise<void>;
}

/** The start answer as far as this module reads it. */
type StartAnswer = { state?: unknown; offer?: unknown; retry_after?: unknown } | undefined;

/** Ask for a start; after a `busy` answer wait its `retry_after` once and ask again. */
async function startGenesis(options: GenesisOptions): Promise<StartAnswer> {
  const first = await post<StartAnswer>("roster-genesis-start", {});
  if (first?.state !== "busy") return first;
  const after = typeof first.retry_after === "number" && Number.isFinite(first.retry_after) ? first.retry_after : 1;
  const seconds = Math.min(Math.max(after, 1), MAX_RETRY_AFTER);
  await (options.wait ?? ((ms) => new Promise<void>((done) => setTimeout(done, ms))))(seconds * 1000);
  return post<StartAnswer>("roster-genesis-start", {});
}

/** The WASM signer for `seed`, fetching the signer module first. */
async function wasmSigner(seed: Uint8Array): Promise<GenesisSigner> {
  await loadBrowserSignerWasm();
  return new TabSigner(seed);
}

/** The 16 bytes of a canonical UUID: the account ID the roster records. */
function accountBytes(userId: string): Uint8Array {
  const hex = userId.replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/.test(hex)) throw new Error("account id is not a UUID");
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

/**
 * Make this deployment's roster genesis if the server says one is needed (module docs).
 *
 * @throws when the server refuses (for example K1: its own host did not answer, so it tries again
 * at the next admin sign-in), the signer refuses the offer, or the finish answer names another
 * roster than the one signed. Nothing is kept then.
 */
export async function makeRosterGenesis(options: GenesisOptions): Promise<GenesisResult> {
  const start = await startGenesis(options);
  if (start?.state === "exists" || start?.state === "unavailable" || start?.state === "busy") return start.state;
  if (start?.state !== "needed" || typeof start.offer !== "string") throw new Error("the server's genesis offer is incomplete");
  const store = options.store ?? (await import("./roster-anchor.on-demand"));
  if (options.sealed || (await store.localAnchor())) return "held";

  const offer = recoveryAuth.decodeBase64url(start.offer);
  const signer = await (options.makeSigner ?? wasmSigner)(options.seed);
  let bytes: Uint8Array;
  let anchor: Uint8Array;
  try {
    const signed = signer.sign_genesis(offer, accountBytes(options.userId));
    bytes = signed.bytes();
    anchor = signed.anchor();
    signed.free();
  } finally {
    signer.free();
  }

  const done = await post<{ deployment?: unknown; digest?: unknown }>("roster-genesis-finish", { signed: recoveryAuth.base64url(bytes) });
  if (done?.deployment !== recoveryAuth.base64url(anchor.slice(4, 36)) || done?.digest !== recoveryAuth.base64url(anchor.slice(36, 100))) {
    throw new Error("the server finished another roster than the one signed");
  }
  if (options.base) await store.rememberRosterKey(options.base, options.userId, undefined);
  if (!(await store.keepOwnGenesis(anchor))) throw new Error("this browser already trusts another roster");
  return "made";
}
