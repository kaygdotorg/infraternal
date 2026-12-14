// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The tab's roster pin: verify the passkey-signed machine roster and look up node keys in it
 * (D449, D491, #580).
 *
 * The browser mesh handshake trusts exactly one node identity key. This module produces that key
 * from the roster, which the administrators sign, so the server cannot name a key of its own.
 * The verification itself runs in WASM (`RosterPin`, crates/infraternal-browser-peer/src/roster.rs).
 * This side moves bytes: it fetches signed pages from the server, frames them, and hands back the
 * verified roster and the copy to save.
 *
 * Anchors (deployment, genesis digest, highest generation seen) never come from a plain server
 * answer. They come from the browser's own saved copy, the account's sealed copy, or a pin code
 * shown by a trusted device. The caller supplies them.
 */
import { RosterPin } from "../vendor/infraternal_browser_peer";
import { anchorFloor, fromBase64, rosterRefusal, RosterRefusedError, sameRoster } from "./anchor";

/** Changes per server page (`ROSTER_PAGE` in crates/infraternal-server/src/auth/roster.rs). */
export const ROSTER_PAGE_CHANGES = 256;

/**
 * Most changes one verification reads from the server before giving up (256 pages).
 *
 * The server is untrusted: without a cap, a server that answered every page in full forever would
 * grow this tab's memory until it died. A real roster changes once per host join or removal, so a
 * deployment needs years to reach this; one that does must be re-anchored (a new pin code), which
 * also bounds the work a fresh browser does.
 */
export const ROSTER_MAX_CHANGES = ROSTER_PAGE_CHANGES * 256;

/** Most decoded roster bytes (genesis and changes) one verification holds, for the same reason. */
export const ROSTER_MAX_BYTES = 16 * 1024 * 1024;

export {
  ANCHOR_BYTES,
  ANCHOR_CODE_PREFIX,
  anchorFloor,
  decodeAnchorCode,
  encodeAnchorCode,
  higherAnchor,
  RosterRefusedError,
  rosterRefusal,
  sameRoster,
  type RosterRefusalKind,
} from "./anchor";

/** Frame changes as `[u32 BE length][change]...` for `RosterPin`. */
export function frameChanges(changes: readonly Uint8Array[]): Uint8Array {
  const total = changes.reduce((sum, change) => sum + 4 + change.length, 0);
  const out = new Uint8Array(total);
  const view = new DataView(out.buffer);
  let at = 0;
  for (const change of changes) {
    view.setUint32(at, change.length);
    out.set(change, at + 4);
    at += 4 + change.length;
  }
  return out;
}

/** One page of the server's `roster` answer (`POST /auth/roster`). */
export interface RosterPage {
  /** False when the deployment has no roster yet. */
  available: boolean;
  /** Base64 genesis, sent only when the request had no `after`. */
  genesis?: string | null;
  /** Base64 changes after the requested generation, oldest first. */
  changes?: string[];
}

/** The browser's own saved copy of a verified roster. */
export interface SavedRoster {
  /** The anchor it was verified from, with the floor raised to `generation`. */
  anchor: Uint8Array;
  /** The roster checkpoint bytes. */
  checkpoint: Uint8Array;
  /** The checkpoint pin bytes. */
  pin: Uint8Array;
  /** The verified generation. */
  generation: number;
}

/** A roster this tab verified. */
export interface VerifiedRoster {
  /** The verified generation. */
  generation: number;
  /** The copy to save; equal to the input copy when nothing new verified. */
  saved: SavedRoster;
  /** The node identity key the roster lists for a 16-byte host ID, or `undefined` for a non-member. */
  nodeIdentity(hostId: Uint8Array): Uint8Array | undefined;
  /**
   * The WASM verifier itself, for code that works on the verified state in WASM (the join-link
   * approver signs its proposal on this head, contracts/join-link.md §7). Valid until
   * {@link release}; never free it directly.
   */
  verifier(): RosterPin;
  /** Free the WASM verifier. Call it once the lookups are done. */
  release(): void;
}

/** What {@link verifyRoster} needs. */
export interface VerifyRosterOptions {
  /** The anchor to verify from (already the highest of the sealed, coded and saved anchors). */
  anchor: Uint8Array;
  /** The browser's saved copy, if any. */
  saved?: SavedRoster;
  /**
   * Without a saved copy: the pin bytes of a copy this browser saved under older roster rules, which the current
   * verifier can no longer read. The replay from genesis must then reach exactly the head that pin names, so the server
   * cannot hand back another history of the same length that leaves out a change this browser already verified
   * (#951). Ignored with a saved copy, which supersedes it.
   */
  seen?: Uint8Array;
  /** Reads one page after a generation, or from genesis when `after` is `undefined`. */
  fetchPage(after: number | undefined): Promise<RosterPage>;
  /** The verifier class; tests may pass a stand-in. Defaults to the WASM `RosterPin`. */
  RosterPinImpl?: typeof RosterPin;
  /**
   * The roster this tab verified last, kept in memory, whose `saved` copy is the one passed as
   * `saved`. When the server has no change after its generation and the anchor's floor is not
   * above it, it is returned as is, with no WASM work (#580 review P2.7).
   */
  current?: VerifiedRoster;
}

/**
 * Verify the roster from `anchor`, catching up from the saved copy when there is one.
 *
 * The WASM module must already be initialized (`loadBrowserPeerWasm`).
 *
 * @throws {@link RosterRefusedError} when nothing can be verified (`missing`), when the server's
 * bytes fail a check (`tampered`), or when the result is older than the anchor or the saved copy
 * (`rollback`). A saved copy of another roster is `tampered`: the browser trusted it first. Bytes
 * that are not base64, a page longer than {@link ROSTER_PAGE_CHANGES}, and a roster past
 * {@link ROSTER_MAX_CHANGES} changes or {@link ROSTER_MAX_BYTES} bytes are `malformed`; the caps
 * keep a hostile server from exhausting the tab's memory.
 */
export async function verifyRoster(options: VerifyRosterOptions): Promise<VerifiedRoster> {
  const { anchor, saved } = options;
  if (saved && !sameRoster(saved.anchor, anchor)) {
    throw new RosterRefusedError("tampered", "the server's roster is not the one this browser saved");
  }
  let after = saved?.generation;
  let genesis: Uint8Array | undefined;
  const changes: Uint8Array[] = [];
  let bytes = 0;
  for (;;) {
    const page = await options.fetchPage(after);
    if (!page.available) break;
    if (after === undefined && page.genesis) {
      genesis = fromBase64(page.genesis);
      bytes += genesis.length;
      if (bytes > ROSTER_MAX_BYTES) throw new RosterRefusedError("malformed", "the server's roster is larger than this browser verifies");
    }
    const listed = page.changes ?? [];
    if (!Array.isArray(listed) || listed.length > ROSTER_PAGE_CHANGES) {
      throw new RosterRefusedError("malformed", "the server's roster page is not a list of at most one page of changes");
    }
    if (changes.length + listed.length > ROSTER_MAX_CHANGES) {
      throw new RosterRefusedError("malformed", "the server's roster is longer than this browser verifies");
    }
    for (const text of listed) {
      const change = fromBase64(text);
      bytes += change.length;
      if (bytes > ROSTER_MAX_BYTES) throw new RosterRefusedError("malformed", "the server's roster is larger than this browser verifies");
      changes.push(change);
    }
    after = (after ?? 0) + listed.length;
    if (listed.length < ROSTER_PAGE_CHANGES) break;
  }
  const current = options.current;
  if (current && changes.length === 0 && saved === current.saved && anchorFloor(anchor) <= current.generation) return current;
  const Impl = options.RosterPinImpl ?? RosterPin;
  let roster: RosterPin;
  try {
    const seen = saved ? undefined : options.seen;
    roster = new Impl(anchor, saved?.anchor, saved?.checkpoint, saved?.pin, genesis, frameChanges(changes), seen);
  } catch (error) {
    throw rosterRefusal(error);
  }
  const generation = roster.generation();
  const unchanged = saved && saved.generation === generation;
  const copy: SavedRoster = unchanged
    ? saved
    : { anchor: roster.anchor(), checkpoint: roster.checkpoint(), pin: roster.pin(), generation };
  return {
    generation,
    saved: copy,
    nodeIdentity: (hostId) => roster.node_identity(hostId),
    verifier: () => roster,
    release: () => roster.free(),
  };
}
