// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The device side of the silent roster genesis (#801 U5, D449, D491; owner G6, K1).
 *
 * **Who signs.** Only an owner setup ceremony signs a genesis (review P2-3 as narrowed by the orch
 * 2026-12-12; D501's 18:41 amendment lets the tab sign it): the owner's new account page, and the
 * owner's "Finish setup" on a later sign-in (`roster-setup.ts`). Each opens the owner's seed with
 * an authenticate for the signer's own PRF input (#926 P2-1, D504). No ordinary sign-in ever signs
 * one, whatever the server says: an admin whose browser and account trust no roster gets the D498
 * question instead ("new account, or lost every admin device?", with its 3-day wait), never a fresh
 * genesis a server could have asked for with a keeper it controls. That path is flagged in
 * `roster-signer.ts` (`rosterAnchorMissing`), outside this module.
 *
 * **What the owner's page does.** It first looks for an anchor it already has (this browser's,
 * the account's sealed copy, or a pending one, below) and asks the server nothing when there is
 * one. Otherwise it asks whether a genesis is needed (`roster-genesis-start`). The server offers
 * its own host, that host's possession proof and roles, with a keeper; this module signs that
 * offer with the person's seed in WASM (`TabSigner`, which keeps only the server's own host,
 * checks its proof and refuses an offer without it; every other host re-joins by link, join link
 * §9) and sends it back (`roster-genesis-finish`). The server countersigns as keeper and serves
 * the roster. With no screen (G6).
 *
 * **Pending anchor.** The anchor comes from this browser's own signature, never from the server's
 * answer: the answer only has to agree with it. It is kept as *pending* before the finish is sent,
 * so a lost answer (closed tab, dropped network) is not lost trust: the next sign-in on this browser
 * checks the server's roster from the pending anchor ({@link resumePendingGenesis}) and adopts it
 * only when that roster verifies from it, the same check every terminal open runs. A roster that
 * does not verify from it drops it.
 *
 * **Ordering.** The genesis runs beside the sign-in hand-over, not on it. Only the final adoption
 * of the anchor joins the hand-over's chain (`ordered`), and it joins only once the start, sign and
 * finish round trips are done (or, on resume, once the roster verified). A roster check made before
 * that finds no anchor yet and treats the roster as unverified, exactly as before any genesis; a
 * check made after the adoption joined the chain waits for it, and for nothing else. The server
 * holds one start at a time; while another is pending it answers `busy` with `retry_after` seconds,
 * and this module waits that long once, off the hand-over, and asks again. It never starts when it
 * already has an anchor, so it never leaves a start pending that blocks another admin.
 *
 * **When an attempt does not finish.** One attempt is one start (with its one busy retry), one
 * signature and one finish. The setup ceremony runs it again on a capped backoff while it does not
 * finish (`roster-setup.ts`, D498, orch GO 2026-12-12 on review P2-B), and aborts it through
 * `signal` once its time is up (review P3-4); this module keeps no timers of its own beyond the one
 * busy wait. A finish that names another roster than the one signed throws
 * {@link RosterMismatchError}, which the ceremony treats as final (review P3-3).
 *
 * A browser or account that already trusts a roster for this server never signs a second
 * genesis, whatever the server says. Starting over after a real reset is a deliberate step
 * (clearing site data, owner R1 (a) re-pair), not a server answer.
 *
 * Loaded only by an owner setup ceremony and by sign-ins that find a pending anchor. The
 * signer WebAssembly (`packages/browser-signer`, its own module apart from the mesh peer's) is
 * fetched only when the server says a genesis is needed.
 */

import { loadBrowserSignerWasm, TabSigner } from "../../../packages/browser-signer/src/index";
import { post, recoveryAuth } from "./auth";

/**
 * What came of one attempt: nothing needed, no keeper on this server, made (or a pending one
 * adopted), held back because an anchor is already trusted, a pending anchor that could not be
 * checked now (kept for the next attempt), or still busy after the one retry. `unavailable`,
 * `pending` and `busy` are worth another attempt later; the others are final.
 */
export type GenesisResult = "exists" | "unavailable" | "made" | "held" | "pending" | "busy";

/** What came of resuming a pending anchor: none kept, adopted, kept for later, or dropped. */
export type ResumeResult = "none" | "adopted" | "kept" | "dropped";

/**
 * The server finished another roster than the one this browser signed, or this browser already
 * trusts another one: a final answer, never retried (review P3-3). The setup flags the D498
 * question for the session.
 */
export class RosterMismatchError extends Error {
  /** Name the mismatch; `message` says which of the two it was. */
  constructor(message: string) {
    super(message);
    this.name = "RosterMismatchError";
  }
}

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
  /** Free the WASM signer and wipe its key. */
  free(): void;
}

/** The anchor storage this module uses (`roster-anchor.on-demand.ts`). */
export interface AnchorStore {
  localAnchor(): Promise<Uint8Array | undefined>;
  keepOwnGenesis(anchor: Uint8Array): Promise<boolean>;
  rememberRosterKey(base: CryptoKey, userId: string, sealed: string | undefined): Promise<void>;
  keepPendingGenesis(anchor: Uint8Array): Promise<void>;
  pendingGenesis(): Promise<Uint8Array | undefined>;
  dropPendingGenesis(): Promise<void>;
}

/**
 * Runs one step in order with the sign-in hand-over and resolves with its result. The default runs
 * it at once; sign-in passes its own chain so a roster check waits for the adoption.
 */
export type Ordered = <T>(step: () => Promise<T>) => Promise<T>;

/** What {@link resumePendingGenesis} needs. */
export interface ResumeOptions {
  /** The anchor storage; defaults to this origin's. */
  store?: AnchorStore;
  /**
   * Verify the server's roster from `anchor`; throws `RosterRefusedError` when it does not verify,
   * anything else when it could not be checked now (including `signal` aborting its fetches).
   * Defaults to the WASM roster check.
   */
  verify?: (anchor: Uint8Array, signal?: AbortSignal) => Promise<void>;
  /** Orders the adoption with the sign-in hand-over. */
  ordered?: Ordered;
  /**
   * Aborts the attempt: its start, busy wait, roster fetches and finish (review P3-4). The setup
   * window aborts it when its time is up and when the window ends (sign-out, page hide), so no
   * attempt, and no copy of the seed it holds, outlives its window (r4 review P3-1).
   */
  signal?: AbortSignal | undefined;
}

/** What {@link makeRosterGenesis} needs. */
export interface GenesisOptions extends ResumeOptions {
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
  /** Waits the given milliseconds before the one retry after `busy`; tests pass a stand-in. */
  wait?: (ms: number) => Promise<void>;
}

/** The start answer as far as this module reads it. */
type StartAnswer = { state?: unknown; offer?: unknown; retry_after?: unknown } | undefined;

/** Runs a step at once: the default when there is no hand-over to order with. */
const immediately: Ordered = (step) => step();

/** This origin's anchor storage, loaded on first use. */
async function originStore(): Promise<AnchorStore> {
  return import("./roster-anchor.on-demand");
}

/** Ask for a start; after a `busy` answer wait its `retry_after` once and ask again. */
async function startGenesis(options: GenesisOptions): Promise<StartAnswer> {
  const first = await post<StartAnswer>("roster-genesis-start", {}, {}, options.signal);
  if (first?.state !== "busy") return first;
  const after = typeof first.retry_after === "number" && Number.isFinite(first.retry_after) ? first.retry_after : 1;
  const seconds = Math.min(Math.max(after, 1), MAX_RETRY_AFTER);
  await untilAborted((options.wait ?? waitFor)(seconds * 1000), options.signal);
  options.signal?.throwIfAborted();
  return post<StartAnswer>("roster-genesis-start", {}, {}, options.signal);
}

/** Resolves after `ms` milliseconds (the busy wait's default). */
function waitFor(ms: number): Promise<void> {
  return new Promise<void>((done) => setTimeout(done, ms));
}

/**
 * `step`, or a rejection as soon as `signal` aborts, whichever comes first: a wait of up to 180 s
 * must not keep an attempt (and its seed copy) alive past its window (r4 review P3-1).
 */
function untilAborted<T>(step: Promise<T>, signal: AbortSignal | undefined): Promise<T> {
  if (!signal) return step;
  signal.throwIfAborted();
  return new Promise<T>((done, fail) => {
    const abort = (): void => { fail(signal.reason); };
    signal.addEventListener("abort", abort, { once: true });
    step.then(done, fail).finally(() => { signal.removeEventListener("abort", abort); });
  });
}

/**
 * The composite public key of `seed` (1,984 bytes, the roster's admin key), from the WASM signer. A new signer wrap
 * carries it to `roster-signer-save`, which keeps every wrap of one account to one key (JSIGNER r6 review P3-E). The
 * module copies `seed` into its own memory and wipes that copy; the caller still owns and wipes `seed`.
 */
export async function signerPublicKey(seed: Uint8Array): Promise<Uint8Array> {
  await loadBrowserSignerWasm();
  const signer = new TabSigner(seed);
  try {
    return signer.public_key();
  } finally {
    signer.free();
  }
}

/** The WASM signer for `seed`, fetching the signer module first. */
async function wasmSigner(seed: Uint8Array): Promise<GenesisSigner> {
  await loadBrowserSignerWasm();
  return new TabSigner(seed);
}

/**
 * The real check of a pending anchor: the server's whole roster must verify from it in the mesh
 * peer's WASM verifier, exactly as a terminal open checks it.
 */
async function verifyFromAnchor(anchor: Uint8Array, signal?: AbortSignal): Promise<void> {
  const { loadBrowserPeerWasm } = await import("../../../packages/browser-peer/src/index");
  const { verifyRoster } = await import("../../../packages/browser-peer/src/roster");
  await loadBrowserPeerWasm();
  const roster = await verifyRoster({
    anchor,
    fetchPage: (after) => post("roster", after === undefined ? {} : { after }, {}, signal),
  });
  roster.release();
}

/** Whether `error` says the roster does not verify (rather than that it could not be checked now). */
function refused(error: unknown): boolean {
  return error instanceof Error && error.name === "RosterRefusedError";
}

/** The 16 bytes of a canonical UUID: the account ID the roster records. */
function accountBytes(userId: string): Uint8Array {
  const hex = userId.replaceAll("-", "");
  if (!/^[0-9a-f]{32}$/.test(hex)) throw new Error("account id is not a UUID");
  return Uint8Array.from(hex.match(/../g) ?? [], (pair) => parseInt(pair, 16));
}

/**
 * Settle an anchor this browser signed earlier but never heard the finish answer for (module
 * docs). Adopts it when the server's roster verifies from it, drops it when the roster does not
 * (or this browser already trusts an anchor), and keeps it for the next sign-in when the roster
 * could not be checked now. Signs nothing and starts nothing.
 */
export async function resumePendingGenesis(options: ResumeOptions = {}): Promise<ResumeResult> {
  const store = options.store ?? (await originStore());
  const pending = await store.pendingGenesis();
  if (!pending) return "none";
  if (await store.localAnchor()) {
    await store.dropPendingGenesis();
    return "dropped";
  }
  try {
    await (options.verify ?? verifyFromAnchor)(pending, options.signal);
  } catch (error) {
    if (!refused(error)) return "kept";
    await store.dropPendingGenesis();
    return "dropped";
  }
  const kept = await (options.ordered ?? immediately)(() => store.keepOwnGenesis(pending));
  await store.dropPendingGenesis();
  return kept ? "adopted" : "dropped";
}

/**
 * Make this deployment's roster genesis in an owner setup ceremony (module docs). Never call it
 * from an ordinary sign-in: that path resumes a pending anchor only.
 *
 * @throws when the server refuses (for example K1: its own host did not answer), the signer
 * refuses the offer, `signal` aborts, or the finish answer is lost (the anchor stays pending);
 * {@link RosterMismatchError} when the finish answer names another roster than the one signed
 * (nothing is kept then).
 */
export async function makeRosterGenesis(options: GenesisOptions): Promise<GenesisResult> {
  const store = options.store ?? (await originStore());
  const ordered = options.ordered ?? immediately;
  // Any anchor this browser or account trusts, checked before the server is asked anything.
  if (options.sealed || (await store.localAnchor())) return "held";
  const resumed = await resumePendingGenesis({ ...options, store, ordered });
  if (resumed === "adopted") return "made";
  if (resumed === "kept") return "pending";

  const start = await startGenesis(options);
  if (start?.state === "exists" || start?.state === "unavailable" || start?.state === "busy") return start.state;
  if (start?.state !== "needed" || typeof start.offer !== "string") throw new Error("the server's genesis offer is incomplete");

  const offer = recoveryAuth.decodeBase64url(start.offer);
  options.signal?.throwIfAborted();
  const signer = await (options.makeSigner ?? wasmSigner)(options.seed);
  let bytes: Uint8Array;
  // The module fetch above can outlast the window; a window that ended meanwhile signs nothing.
  if (options.signal?.aborted) { signer.free(); options.signal.throwIfAborted(); }
  let anchor: Uint8Array;
  try {
    const signed = signer.sign_genesis(offer, accountBytes(options.userId));
    bytes = signed.bytes();
    anchor = signed.anchor();
    signed.free();
  } finally {
    signer.free();
  }

  // Kept before the finish leaves, so a lost answer is resumed at the next sign-in.
  await store.keepPendingGenesis(anchor);
  const done = await post<{ deployment?: unknown; digest?: unknown }>("roster-genesis-finish", { signed: recoveryAuth.base64url(bytes) }, {}, options.signal);
  if (done?.deployment !== recoveryAuth.base64url(anchor.slice(4, 36)) || done?.digest !== recoveryAuth.base64url(anchor.slice(36, 100))) {
    await store.dropPendingGenesis();
    throw new RosterMismatchError("the server finished another roster than the one signed");
  }
  if (options.base) await store.rememberRosterKey(options.base, options.userId, undefined);
  const kept = await ordered(() => store.keepOwnGenesis(anchor));
  await store.dropPendingGenesis();
  if (!kept) throw new RosterMismatchError("this browser already trusts another roster");
  return "made";
}
