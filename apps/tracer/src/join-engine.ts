// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The join-link page's engine (contracts/join-link.md §7, D498, #801): the one seam between the
 * screen that shows a device's request and the WebAssembly that checks the device's offer and,
 * since D533, answers it.
 *
 * D533 (kayg, 2026-12-13) lets the tab approve a join link with the admin key it holds from setup,
 * until the browser extension can hold an admin key and takes over. That is the one roster change
 * the tab answers; every other one stays off the web.
 *
 * The screen asks for four things and nothing else:
 * - {@link JoinEngine.open}: check `tag_machine` with the link's secret over the bytes the server
 *   returned, then the offer itself. The secret is zeroed in place whether it passes or not.
 * - {@link JoinEngine.roster}: this tab's own verified roster head, so the screen can say whether
 *   the device is new, has new keys, is already listed, or can't join (§7 "Which operation").
 * - {@link JoinEngine.unlock}: the Approve tap, which binds this person to the request and opens
 *   their signing key in the roster signer WebAssembly.
 * - {@link JoinSigner.answer}: the signed answer on a verified head (`join-approve.ts` runs the loop).
 *
 * The real engine runs every check in WebAssembly: the browser peer (`JoinRequest`, `RosterPin`;
 * `crates/infraternal-browser-peer/src/join.rs`) checks and names, and the roster signer
 * (`TabSigner.answer_join`; `crates/infraternal-browser-signer`) checks again and signs. Nothing in
 * this file parses an offer, computes a tag or builds a proposal. Browser specs on the preview
 * build replace the whole engine with `window.__tracerJoinEngineDouble`, which a production build
 * never reads.
 *
 * The rebuilt WebAssembly that exports `JoinRequest` is not vendored yet; {@link joinRequestClass}
 * is the one function that changes when it is. Until then the screen refuses with a plain sentence
 * and names nothing.
 */
import { AuthError, approveJoinLinkTap, post } from "./auth";
import * as browserPeer from "../../../packages/browser-peer/vendor/infraternal_browser_peer";
import { loadBrowserPeerWasm } from "../../../packages/browser-peer/src";
import { loadBrowserSignerWasm, TabSigner } from "../../../packages/browser-signer/src/index";
import { RosterRefusedError } from "../../../packages/browser-peer/src/anchor";
import { sameRoster, verifyRoster, type RosterPage, type SavedRoster, type VerifiedRoster, type VerifyRosterOptions } from "../../../packages/browser-peer/src/roster";
import { keepVerifiedRoster, savedRoster, trustedAnchor } from "./roster-anchor.on-demand";

/**
 * The operation the approver's roster allows for this offer (§7 "Which operation"): `add`,
 * `replace`, `anchor`, or `refuse:` and one of `retired`, `keys-in-use`, `remove-first`,
 * `host-limit`, `key-history-full`.
 */
export type JoinOperationName = string;

/**
 * A verified roster head. Valid until {@link JoinRoster.release}. Reading it changes nothing this browser keeps: the
 * head is provisional until {@link JoinRoster.publish}, so a caller that looks at it and then refuses (an anchor)
 * leaves the saved checkpoint and the cache as they were.
 */
export interface JoinRoster {
  /** The verified generation. */
  readonly generation: number;
  /**
   * Keep this head: save its checkpoint and make it the one later reads start from. Called only once the head is
   * used for an answer; a head older than the one already kept is left alone. Calling it again returns the same
   * publication, so every caller sees how it settled; after {@link JoinRoster.release} it refuses as `ended`.
   */
  publish(): Promise<void>;
  /** Free what the head holds in WebAssembly; a head never published is freed here. */
  release(): void;
}

/** One host request the tab opened: the offer whose `tag_machine` checked. */
export interface JoinRequestHandle {
  /** The host's name as it sent it. */
  readonly name: string;
  /** How the infraternal agent runs on the host. */
  readonly mode: "system" | "user";
  /** The uid of a user install. */
  readonly uid: number | undefined;
  /** True when the host joins the mesh. */
  readonly inMesh: boolean;
  /** Which operation `roster` allows (§7). */
  operation(roster: JoinRoster): JoinOperationName;
  /** Free the request. */
  free(): void;
}

/** The server's bytes for a join request, exactly as it returned them. */
export interface JoinFields {
  offer: Uint8Array;
  identityKey: Uint8Array;
  tagMachine: Uint8Array;
}

/** A signed answer for `link-propose` (D533). */
export interface JoinAnswer {
  /** The proposal bytes; absent for an anchor-only answer. */
  proposal: Uint8Array | undefined;
  /** `tag_approver` with a proposal, `tag_anchor` without one. */
  tag: Uint8Array;
  /** The verified head the answer was made on. */
  pin: Uint8Array;
  /** The genesis digest this browser's anchor names. */
  genesisDigest: Uint8Array;
}

/** The person's signing key, opened for one request. Free it when the request ends. */
export interface JoinSigner {
  /**
   * Answer the request on `roster`'s head as the person who approved `operation`. `secret` is a copy of the link's
   * secret; the signer wipes its own copy, the caller zeroes this one.
   */
  answer(secret: Uint8Array, fields: JoinFields, roster: JoinRoster, origin: string, operation: "add" | "replace" | "anchor"): JoinAnswer;
  /** Wipe the key. */
  free(): void;
}

/** Why the engine refused, in the words the screen chooses its sentence by. */
export type JoinEngineFailure =
  /** The link's secret, the tag or the offer did not check: the link doesn't match the request. */
  | "mismatch"
  /** This browser has no trusted roster anchor, or the server has no roster yet. */
  | "no-roster"
  /** The server's roster failed this tab's check. */
  | "roster"
  /** This build can't check join links yet. */
  | "unavailable"
  /** The roster now allows another answer than the one the person approved. */
  | "changed"
  /** This person's key is not an admin key in the roster. */
  | "not-admin"
  /** The link's deadline passed at a step that would have used the secret or the seed: the request is over. */
  | "ended";

/** A refusal from the engine; {@link failure} says which sentence the screen shows. */
export class JoinEngineError extends Error {
  /** Keep the failure kind; the message is for logs only and never shown. */
  constructor(readonly failure: JoinEngineFailure, message: string) {
    super(message);
    this.name = "JoinEngineError";
  }
}

/** What the screen needs to check a join link and name what the host asks for. */
export interface JoinEngine {
  /**
   * Check the request with the link's secret; the secret is zeroed in place. Past `deadline` (a `Date.now()` time),
   * checked again once the code has loaded and right before the check, it refuses as `ended` and checks nothing.
   */
  open(secret: Uint8Array, fields: JoinFields, deadline: number): Promise<JoinRequestHandle>;
  /**
   * This tab's verified roster head, read fresh; its page reads stop when `signal` aborts. Past `deadline` (a
   * `Date.now()` time), checked before the first page and before every further page, it refuses as `ended`.
   */
  roster(signal: AbortSignal | undefined, deadline: number): Promise<JoinRoster>;
  /**
   * The Approve tap for request `code`: binds this person to it and opens their signing key (D533). `signal` stops the
   * passkey prompt and the requests; a caller that gives up still frees a signer that arrives late (`untilAborted`).
   * When `ownDevice` is set, the server records the committed host as the infraternal agent on your server (#901).
   */
  unlock(code: string, signal: AbortSignal | undefined, deadline: number, ownDevice?: boolean): Promise<JoinSigner>;
}

/** True only in the preview build (`INFRATERNAL_CLUSTERS_PREVIEW=1`, build.ts); a production build drops the stand-in. */
declare const __CLUSTERS_PREVIEW__: boolean;

/** The engine the screen uses: the preview build's stand-in when a spec installed one, else the real one. */
export function joinEngine(): JoinEngine {
  if (__CLUSTERS_PREVIEW__ && window.__tracerJoinEngineDouble) return standIn(window.__tracerJoinEngineDouble);
  return realEngine;
}

/**
 * A spec's stand-in, with its refusals turned into {@link JoinEngineError}s. A spec's init script can't construct
 * this module's classes, so it throws `{ failure }` objects instead, and `{ status, message }` for an {@link AuthError}
 * the Approve tap would raise (a request that expired at `device-approve-start` or `-finish` is a 401).
 */
function standIn(double: JoinEngine): JoinEngine {
  const typed = (error: unknown): unknown => {
    const { failure, status, message } = (error ?? {}) as { failure?: unknown; status?: unknown; message?: unknown };
    if (typeof failure === "string") return new JoinEngineError(failure as JoinEngineFailure, "stand-in refusal");
    if (typeof status === "number" && typeof message === "string" && !(error instanceof Error)) return new AuthError(message, status);
    return error;
  };
  const guard = <T>(run: () => T): T => {
    try {
      return run();
    } catch (error) {
      throw typed(error);
    }
  };
  return {
    open: async (secret, fields, deadline) => {
      let request: JoinRequestHandle;
      try {
        checkDeadline(deadline);
        request = await double.open(secret, fields, deadline);
      } catch (error) {
        throw typed(error);
      }
      // As the real engine does after its load: a check that answered past the deadline is not used.
      if (Date.now() >= deadline) {
        request.free();
        secret.fill(0);
        checkDeadline(deadline);
      }
      return {
        name: request.name,
        mode: request.mode,
        uid: request.uid,
        inMesh: request.inMesh,
        operation: (roster) => guard(() => request.operation(roster)),
        free: () => request.free(),
      };
    },
    roster: (signal, deadline) => headWithin(deadline, async () => {
      try {
        const roster = await double.roster(signal, deadline);
        // A spec's stand-in may keep nothing; then publishing is a no-op.
        return { generation: roster.generation, publish: () => roster.publish?.() ?? Promise.resolve(), release: () => roster.release() };
      } catch (error) {
        throw typed(error);
      }
    }, (late) => late.release()),
    unlock: async (code, signal, deadline, ownDevice) => {
      let signer: JoinSigner;
      try {
        checkDeadline(deadline);
        signer = await double.unlock(code, signal, deadline, ownDevice);
      } catch (error) {
        throw typed(error);
      }
      if (Date.now() >= deadline) {
        signer.free();
        checkDeadline(deadline);
      }
      return {
        answer: (secret, fields, roster, origin, operation) => guard(() => signer.answer(secret, fields, roster, origin, operation)),
        free: () => signer.free(),
      };
    },
  };
}

declare global {
  interface Window {
    /** A spec's stand-in engine (preview build only); see {@link joinEngine}. */
    __tracerJoinEngineDouble?: JoinEngine;
  }
}

/** The `JoinRequest` class the WebAssembly exports, as the page calls it. */
interface JoinRequestWasm {
  name(): string;
  mode(): string;
  uid(): number | undefined;
  in_mesh(): boolean;
  operation(roster: browserPeer.RosterPin): string;
  free(): void;
}

/** The `JoinRequest` constructor. */
type JoinRequestClass = new (secret: Uint8Array, offer: Uint8Array, identityKey: Uint8Array, tagMachine: Uint8Array) => JoinRequestWasm;

/**
 * The WebAssembly's `JoinRequest` class, or `undefined` while the shipped build predates it. Read
 * through the module namespace so this file builds against either build.
 */
function joinRequestClass(): JoinRequestClass | undefined {
  return (browserPeer as unknown as { JoinRequest?: JoinRequestClass }).JoinRequest;
}

/** The `kind:` prefix of a WebAssembly error string, mapped to the screen's failure kinds. */
function wasmFailure(error: unknown, fallback: JoinEngineFailure): JoinEngineError {
  const text = typeof error === "string" ? error : error instanceof Error ? error.message : "";
  const kind = text.slice(0, text.indexOf(":"));
  const failure: JoinEngineFailure = kind === "secret" || kind === "offer"
    ? "mismatch"
    : kind === "changed" || kind === "refused"
      ? "changed"
      : kind === "admin"
        ? "not-admin"
        : kind === "roster"
          ? "roster"
          : fallback;
  return new JoinEngineError(failure, text || "join engine failure");
}

/** The roster signer's `TabJoinAnswer`, as the page reads it. */
interface TabJoinAnswerWasm {
  proposal(): Uint8Array | undefined;
  tag(): Uint8Array;
  pin(): Uint8Array;
  genesis_digest(): Uint8Array;
  free(): void;
}

/**
 * Fresh copies of the byte arguments that go into a WebAssembly call beside a secret, made before the call.
 *
 * The generated glue copies arguments into the module's memory in order, secret first, and a later argument that fails
 * to convert (a view over a detached buffer) throws in the glue before Rust runs, so nothing ever wipes the secret's
 * copy (all 32 bytes left in the peer, 24 in the signer). Copying the others here first makes any such
 * failure happen before the secret goes in: `slice` throws on a detached view, and the copies it returns cannot fail.
 */
export function beforeSecret<Parts extends readonly Uint8Array[]>(...parts: Parts): { -readonly [K in keyof Parts]: Uint8Array } {
  return parts.map((part) => part.slice()) as { -readonly [K in keyof Parts]: Uint8Array };
}

/** The roster signer's `TabSigner`, with `answer_join` (D533). */
interface TabSignerWasm {
  answer_join(
    secret: Uint8Array, offer: Uint8Array, identityKey: Uint8Array, tagMachine: Uint8Array,
    anchor: Uint8Array, checkpoint: Uint8Array, pin: Uint8Array, origin: string, operation: string,
  ): TabJoinAnswerWasm;
  free(): void;
}

/** Load the roster signer's WebAssembly, as `unavailable` when it can't load. Holds no secret. */
async function loadTabSigner(): Promise<void> {
  try {
    await loadBrowserSignerWasm();
  } catch (error) {
    throw new JoinEngineError("unavailable", error instanceof Error ? error.message : "roster signer did not load");
  }
}

/**
 * Make the roster signer from `seed`, synchronously, once {@link loadTabSigner} finished; `seed` is zeroed here on
 * every path. Being synchronous, nothing can cancel between the seed and the signer, so no signer is ever built for an
 * approval that ended (#801). Throws `unavailable` when the shipped signer predates `answer_join`, read
 * through the module namespace so this file builds against either build.
 */
function tabSigner(seed: Uint8Array): TabSignerWasm {
  try {
    const signer = new TabSigner(seed) as unknown as Partial<TabSignerWasm> & { free(): void };
    if (typeof signer.answer_join !== "function") {
      signer.free();
      throw new JoinEngineError("unavailable", "this build's signer has no answer_join export");
    }
    return signer as TabSignerWasm;
  } catch (error) {
    if (error instanceof JoinEngineError) throw error;
    throw new JoinEngineError("unavailable", error instanceof Error ? error.message : "roster signer did not load");
  } finally {
    seed.fill(0);
  }
}

/**
 * What a failed roster read is to the screen. The server's own answers stay what they are: the session ended (401) or
 * may not read the roster (403) is an {@link AuthError}, so the screen ends the request through its one end path rather
 * than calling the roster broken (#801); an abort stays an abort. A roster this browser has none of is
 * `no-roster`; anything else the check refused is `roster`.
 */
export function rosterReadFailure(error: unknown, aborted: boolean): unknown {
  if (error instanceof AuthError || error instanceof JoinEngineError || aborted) return error;
  if (error instanceof RosterRefusedError && error.kind === "missing") return new JoinEngineError("no-roster", error.message);
  return new JoinEngineError("roster", error instanceof Error ? error.message : "roster check failed");
}

/**
 * Throw `ended` when `deadline` (a `Date.now()` time) has passed. Called right before every step that uses the link's
 * secret or the account's seed, and after every await that could have outlasted it: timers stop while a page is frozen
 * or a phone sleeps, so only a check at the step itself holds the deadline (#801).
 */
export function checkDeadline(deadline: number): void {
  if (Date.now() >= deadline) throw new JoinEngineError("ended", "the join link's deadline passed");
}

/**
 * Read a roster head for a join link within its `deadline` (a `Date.now()` time): the clock is read before the read
 * starts and again once it has resolved (its last page answered and the head verified), because timers stop while a
 * page is frozen and only a check at the step itself holds the deadline. A head that resolved late is handed to `drop`
 * (released, never saved or used) and the read refuses as `ended` (#801). The production engine and the
 * preview stand-in both read through this one function, so a spec of the stand-in tests the guard production runs.
 */
export async function headWithin<Head>(deadline: number, read: () => Promise<Head>, drop: (late: Head) => void): Promise<Head> {
  checkDeadline(deadline);
  const head = await read();
  try {
    checkDeadline(deadline);
  } catch (error) {
    drop(head);
    throw error;
  }
  return head;
}

/**
 * `fetchPage` with the join link's deadline read right before each page is asked for: a roster read that spans a frozen
 * page asks for no further page once it wakes past the deadline, and refuses as `ended` (#801).
 */
export function pagesBefore<After, Page>(deadline: number, fetchPage: (after: After) => Promise<Page>): (after: After) => Promise<Page> {
  // Async, so a late page is a rejected promise like any other failed page, never a synchronous throw.
  return async (after) => {
    checkDeadline(deadline);
    return await fetchPage(after);
  };
}

/** The three steps of unlocking the roster signer, apart so {@link unlockInOrder}'s order can be tested alone. */
export interface UnlockSteps<Signer> {
  /** Load the signer's code. Holds no secret. */
  load(): Promise<void>;
  /** The passkey tap: unwraps the account's roster seed. */
  tap(): Promise<Uint8Array>;
  /** Make the signer from the seed, synchronously, zeroing the seed. */
  build(seed: Uint8Array): Signer;
}

/**
 * Unlock in the order that keeps the seed shortest: the code loads first, holding nothing, so a stalled or abandoned
 * load never holds the seed; the tap comes only after, and a seed that arrives after `signal` aborted is zeroed and
 * builds nothing; the build is synchronous, so nothing can cancel between the seed and the signer (#801).
 */
export async function unlockInOrder<Signer>(steps: UnlockSteps<Signer>, signal: AbortSignal | undefined, deadline: number): Promise<Signer> {
  await steps.load();
  signal?.throwIfAborted();
  checkDeadline(deadline);
  const seed = await steps.tap();
  if (signal?.aborted || Date.now() >= deadline) {
    seed.fill(0);
    signal?.throwIfAborted();
    checkDeadline(deadline);
  }
  return steps.build(seed);
}

/** A {@link JoinRoster} over a verified roster. */
export interface RealRoster extends JoinRoster {
  readonly verified: VerifiedRoster;
}

/** What a roster read for a join link needs from outside: the production engine passes the real ones, tests fakes. */
export interface RosterReadParts {
  /** Load the browser peer's WebAssembly. */
  load(): Promise<void>;
  /** This browser's trusted roster anchor, if it has one. */
  trustedAnchor(): Promise<Uint8Array | undefined>;
  /** This browser's saved copy of the roster, if any. */
  savedRoster(): Promise<SavedRoster | undefined>;
  /** Verify the roster from the anchor ({@link verifyRoster}). */
  verify(options: VerifyRosterOptions): Promise<VerifiedRoster>;
  /** Save a newly verified copy. */
  keep(saved: SavedRoster): Promise<void>;
  /** Read one roster page from the server. */
  fetchPage(after: number | undefined, signal: AbortSignal | undefined): Promise<RosterPage>;
}

/**
 * The join engine's roster read, with its own cache: the head verified last, so opening another link while the roster
 * is unchanged does no WebAssembly work.
 *
 * Ownership. Each verified head counts its holders: every screen handle handed out, and every read in flight that
 * borrowed it as its starting point (`current`). A head is freed exactly once, when nothing holds it and the cache has
 * moved on to a newer one, whichever happens last. A borrowed head is the cache's, never the read's: a read that ends
 * late frees only a head it made itself, and gives its borrow back in `finally`. Without the borrow, a second read
 * that moved the cache on would free the head under the first, and the first's late cleanup would free it again
 * (the shipped verifier throws "null pointer passed to rust" on that second free, hiding `ended`).
 */
export function rosterReader(parts: RosterReadParts): (signal: AbortSignal | undefined, deadline: number) => Promise<RealRoster> {
  let lastVerified: VerifiedRoster | undefined;
  /**
   * Publications run one at a time, in the order they were asked for (#801): the newer-head check and the
   * cache swap of one publication can't interleave with another's save. A failed one doesn't stop the next.
   */
  let publishing: Promise<void> = Promise.resolve();
  const holders = new Map<VerifiedRoster, number>();
  const hold = (verified: VerifiedRoster): void => {
    holders.set(verified, (holders.get(verified) ?? 0) + 1);
  };
  /** Give back one hold, and free `verified` when nothing holds it any more. */
  const letGo = (verified: VerifiedRoster): void => {
    holders.set(verified, (holders.get(verified) ?? 0) - 1);
    freeIfUnused(verified);
  };
  /** Free `verified` when nothing holds it and the cache has moved on. */
  const freeIfUnused = (verified: VerifiedRoster): void => {
    if (verified === lastVerified || (holders.get(verified) ?? 0) > 0) return;
    holders.delete(verified);
    verified.release();
  };
  return async (signal, deadline) => {
    let borrowed: VerifiedRoster | undefined;
    try {
      // The same guard as the stand-in's: a head that verified after the deadline is freed, never saved or used.
      const { verified, saved } = await headWithin(deadline, async () => {
        await parts.load();
        const anchor = await parts.trustedAnchor();
        if (!anchor) throw new JoinEngineError("no-roster", "this browser has no trusted roster anchor");
        const reuse = lastVerified && sameRoster(lastVerified.saved.anchor, anchor) ? lastVerified : undefined;
        if (reuse) {
          borrowed = reuse;
          hold(reuse);
        }
        const saved = reuse?.saved ?? (await parts.savedRoster());
        try {
          const verified = await parts.verify({
            anchor,
            ...(saved ? { saved } : {}),
            ...(reuse ? { current: reuse } : {}),
            fetchPage: pagesBefore(deadline, (after: number | undefined) => parts.fetchPage(after, signal)),
          });
          return { verified, saved };
        } catch (error) {
          throw rosterReadFailure(error, signal?.aborted ?? false);
        }
      }, (late) => {
        // Only a head this read made is its to free; the borrowed one goes back through `finally`.
        if (late.verified !== borrowed) freeIfUnused(late.verified);
      });
      // Nothing is saved or cached yet: the caller publishes the head only once it uses it (#801).
      hold(verified);
      let released = false;
      /**
       * The one publication of this head, made on the first call and handed to every later one, so a second caller
       * waits for the same outcome (and sees the same failure) instead of returning before the save settled. It holds
       * the head on its own until it settles: a `release` meanwhile gives back only the screen's hold, so the head is
       * never freed under the save, nor cached after being freed (#801).
       */
      let publication: Promise<void> | undefined;
      return {
        verified,
        generation: verified.generation,
        publish: () => {
          // Released first: once the screen let the head go, publishing refuses, even if an earlier publication
          // succeeded (#801).
          if (released) return Promise.reject(new JoinEngineError("ended", "a released roster head can't be published"));
          if (publication) return publication;
          hold(verified);
          const run = publishing.then(async () => {
            // Never step back: a head older than the kept one is neither saved nor cached. Publications are serial,
            // so nothing moves the cache between this check and the swap below.
            if (lastVerified && lastVerified !== verified && lastVerified.generation > verified.generation) return;
            if (verified.saved !== saved) await parts.keep(verified.saved);
            if (verified !== lastVerified) {
              const previous = lastVerified;
              lastVerified = verified;
              if (previous) freeIfUnused(previous);
            }
          }).finally(() => letGo(verified));
          publishing = run.catch(() => undefined);
          publication = run;
          return run;
        },
        release: () => {
          if (released) return;
          released = true;
          letGo(verified);
        },
      };
    } finally {
      if (borrowed) letGo(borrowed);
    }
  };
}

/** The production roster read, made on first use. */
let realRoster: ReturnType<typeof rosterReader> | undefined;

/** The production engine. */
const realEngine: JoinEngine = {
  async open(secret, fields, deadline) {
    const JoinRequest = joinRequestClass();
    if (!JoinRequest) {
      secret.fill(0);
      throw new JoinEngineError("unavailable", "this build has no JoinRequest export");
    }
    try {
      await loadBrowserPeerWasm();
    } catch (error) {
      secret.fill(0);
      throw new JoinEngineError("unavailable", error instanceof Error ? error.message : "browser-peer wasm did not load");
    }
    let request: JoinRequestWasm;
    try {
      // The load may have resolved long after the deadline (a frozen page): no check with a secret that outlived it.
      checkDeadline(deadline);
      const [offer, identityKey, tagMachine] = beforeSecret(fields.offer, fields.identityKey, fields.tagMachine);
      request = new JoinRequest(secret, offer, identityKey, tagMachine);
    } catch (error) {
      if (error instanceof JoinEngineError) throw error;
      throw wasmFailure(error, "mismatch");
    } finally {
      // The constructor zeroes it too; this covers a throw before it ran.
      secret.fill(0);
    }
    const mode = request.mode();
    return {
      name: request.name(),
      mode: mode === "user" ? "user" : "system",
      uid: request.uid() ?? undefined,
      inMesh: request.in_mesh(),
      operation: (roster) => request.operation((roster as RealRoster).verified.verifier()),
      free: () => request.free(),
    };
  },

  roster(signal, deadline) {
    realRoster ??= rosterReader({
      load: async () => { await loadBrowserPeerWasm(); },
      trustedAnchor,
      savedRoster,
      verify: verifyRoster,
      keep: keepVerifiedRoster,
      fetchPage: (after, signal) => post<RosterPage>("roster", after === undefined ? {} : { after }, {}, signal),
    });
    return realRoster(signal, deadline);
  },

  async unlock(code, signal, deadline, ownDevice) {
    const signer = await unlockInOrder({ load: loadTabSigner, tap: () => approveJoinLinkTap(code, signal, deadline, ownDevice), build: tabSigner }, signal, deadline);
    return {
      answer(secret, fields, roster, origin, operation) {
        const { saved } = (roster as RealRoster).verified;
        let answer: TabJoinAnswerWasm;
        try {
          const [offer, identityKey, tagMachine, anchor, checkpoint, pin] = beforeSecret(
            fields.offer, fields.identityKey, fields.tagMachine, saved.anchor, saved.checkpoint, saved.pin,
          );
          answer = signer.answer_join(secret, offer, identityKey, tagMachine, anchor, checkpoint, pin, origin, operation);
        } catch (error) {
          throw wasmFailure(error, "roster");
        }
        try {
          return { proposal: answer.proposal() ?? undefined, tag: answer.tag(), pin: answer.pin(), genesisDigest: answer.genesis_digest() };
        } finally {
          answer.free();
        }
      },
      free: () => signer.free(),
    };
  },
};
