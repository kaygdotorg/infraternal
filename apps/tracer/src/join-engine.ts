// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The join-link page's engine (contracts/join-link.md §7, D498, #801): the one seam between the
 * screen that shows a host's request and the WebAssembly that checks the host's offer.
 *
 * The web never vouches for a host (web never, kayg 2026-12-11 18:20). It never adds one, never
 * gives one new keys and never answers a re-join with an anchor: every answer comes from the
 * infraternal app, the CLI or the browser extension on one of the person's devices. So the engine
 * only checks and names; it has nothing to answer with.
 *
 * The screen asks for two things and nothing else:
 * - {@link JoinEngine.open}: check `tag_machine` with the link's secret over the bytes the server
 *   returned, then the offer itself. The secret is zeroed in place whether it passes or not.
 * - {@link JoinEngine.roster}: this tab's own verified roster head, so the screen can say whether
 *   the host is new, has new keys, is already in the roster, or can't join (§7 "Which operation").
 *
 * The real engine runs every check in the browser-peer WebAssembly (`JoinRequest`, `RosterPin`;
 * `crates/infraternal-browser-peer/src/join.rs`). Nothing in this file parses an offer, computes a
 * tag or builds a proposal. Browser specs on the preview build replace the whole engine with
 * `window.__tracerJoinEngineDouble`, which a production build never reads.
 *
 * The rebuilt WebAssembly that exports `JoinRequest` is not vendored yet; {@link joinRequestClass}
 * is the one function that changes when it is. Until then the screen refuses with a plain sentence
 * and names nothing.
 */
import { post } from "./auth";
import * as browserPeer from "../../../packages/browser-peer/vendor/infraternal_browser_peer";
import { loadBrowserPeerWasm } from "../../../packages/browser-peer/src";
import { RosterRefusedError } from "../../../packages/browser-peer/src/anchor";
import { sameRoster, verifyRoster, type RosterPage, type VerifiedRoster } from "../../../packages/browser-peer/src/roster";
import { keepVerifiedRoster, rosterStart, trustedAnchor, type RosterStart } from "./roster-anchor.on-demand";

/**
 * The operation the approver's roster allows for this offer (§7 "Which operation"): `add`,
 * `replace`, `anchor`, or `refuse:` and one of `retired`, `keys-in-use`, `remove-first`,
 * `host-limit`, `key-history-full`.
 */
export type JoinOperationName = string;

/** A verified roster head. Valid until {@link JoinRoster.release}. */
export interface JoinRoster {
  /** The verified generation. */
  readonly generation: number;
  /** Free what the head holds in WebAssembly. */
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

/** Why the engine refused, in the words the screen chooses its sentence by. */
export type JoinEngineFailure =
  /** The link's secret, the tag or the offer did not check: the link doesn't match the request. */
  | "mismatch"
  /** This browser has no trusted roster anchor, or the server has no roster yet. */
  | "no-roster"
  /** The server's roster failed this tab's check. */
  | "roster"
  /** This build can't check join links yet. */
  | "unavailable";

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
  /** Check the request with the link's secret; the secret is zeroed in place. */
  open(secret: Uint8Array, fields: { offer: Uint8Array; identityKey: Uint8Array; tagMachine: Uint8Array }): Promise<JoinRequestHandle>;
  /** This tab's verified roster head, read fresh. */
  roster(): Promise<JoinRoster>;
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
 * this module's class, so it throws `{ failure }` objects instead.
 */
function standIn(double: JoinEngine): JoinEngine {
  const typed = (error: unknown): unknown => {
    const failure = (error as { failure?: unknown } | null)?.failure;
    return typeof failure === "string" ? new JoinEngineError(failure as JoinEngineFailure, "stand-in refusal") : error;
  };
  const guard = <T>(run: () => T): T => {
    try {
      return run();
    } catch (error) {
      throw typed(error);
    }
  };
  return {
    open: async (secret, fields) => {
      let request: JoinRequestHandle;
      try {
        request = await double.open(secret, fields);
      } catch (error) {
        throw typed(error);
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
    roster: async () => {
      try {
        return await double.roster();
      } catch (error) {
        throw typed(error);
      }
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
  const failure: JoinEngineFailure = kind === "secret" || kind === "offer" ? "mismatch" : fallback;
  return new JoinEngineError(failure, text || "join engine failure");
}

/** A {@link JoinRoster} over a verified roster. */
interface RealRoster extends JoinRoster {
  readonly verified: VerifiedRoster;
}

/** The roster this tab verified last for a join link, so opening another link while the roster is unchanged does no WebAssembly work. */
let lastVerified: VerifiedRoster | undefined;

/**
 * How many screen handles hold each verified roster. A roster is freed once no handle holds it and the cache has
 * moved on to a newer one, whichever happens last, and never twice.
 */
const holders = new Map<VerifiedRoster, number>();

/** Free `verified` when nothing holds it any more. */
function freeIfUnused(verified: VerifiedRoster): void {
  if (verified === lastVerified || (holders.get(verified) ?? 0) > 0) return;
  holders.delete(verified);
  verified.release();
}

/** The production engine. */
const realEngine: JoinEngine = {
  async open(secret, fields) {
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
      request = new JoinRequest(secret, fields.offer, fields.identityKey, fields.tagMachine);
    } catch (error) {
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

  async roster() {
    await loadBrowserPeerWasm();
    const anchor = await trustedAnchor();
    if (!anchor) throw new JoinEngineError("no-roster", "this browser has no trusted roster anchor");
    const reuse = lastVerified && sameRoster(lastVerified.saved.anchor, anchor) ? lastVerified : undefined;
    let verified: VerifiedRoster;
    let start: RosterStart = {};
    try {
      // The saved copy and an older copy's head come from one read, so another tab's save never falls between them (#951).
      start = reuse ? { saved: reuse.saved } : await rosterStart(anchor);
      const { saved, seen } = start;
      verified = await verifyRoster({
        anchor,
        ...(saved ? { saved } : {}),
        ...(seen ? { seen } : {}),
        ...(reuse ? { current: reuse } : {}),
        fetchPage: (after) => post<RosterPage>("roster", after === undefined ? {} : { after }),
      });
    } catch (error) {
      if (error instanceof RosterRefusedError && error.kind === "missing") throw new JoinEngineError("no-roster", error.message);
      throw new JoinEngineError("roster", error instanceof Error ? error.message : "roster check failed");
    }
    if (verified.saved !== start.saved) await keepVerifiedRoster(verified.saved);
    holders.set(verified, (holders.get(verified) ?? 0) + 1);
    if (verified !== lastVerified) {
      const previous = lastVerified;
      lastVerified = verified;
      if (previous) freeIfUnused(previous);
    }
    let released = false;
    return {
      verified,
      generation: verified.generation,
      release: () => {
        if (released) return;
        released = true;
        holders.set(verified, (holders.get(verified) ?? 1) - 1);
        freeIfUnused(verified);
      },
    } satisfies RealRoster;
  },
};
