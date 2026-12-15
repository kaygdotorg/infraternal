// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Who holds a host's join-link secret on this page, from the moment the link is read until the request is over, and how
 * the page ends every holder at once when its session ends.
 *
 * A secret has one owner at a time (contracts/join-link.md §3: it lives only as long as the request):
 *
 * 1. From the read to the approval screen, an {@link OwnedJoinLink} made by {@link ownJoinLink}. It watches the deadline
 *    and `pagehide` itself, so a wait of any length (a sign-in, a session check, loading the screen's code) never keeps
 *    the secret past either. Whoever waits holds the owned link, never the code alone: the code is only reachable
 *    through it, so a continuation that wakes after the link ended finds it ended and draws no approval for the code
 *    (where a captured code reached the server without its secret and was read as a phone's request).
 * 2. From {@link OwnedJoinLink.take} on, the approval screen (`device-approval.on-demand.ts`), which registers its quiet
 *    end with {@link holdApprovalScreen}.
 *
 * {@link leaveDeviceApproval} ends both kinds synchronously: `main.ts` calls it when a session ends, before it draws
 * sign-in (#801). This module is eager and tiny on purpose: the page owns and ends secrets without loading
 * the screen's chunk.
 */

/** Why an owned link ended before the screen took it: past its deadline, the page put away, or the session ended. */
export type JoinLinkEnd = "expired" | "pagehide" | "session";

/** A host's join link waiting for the approval screen: its code, and its secret behind a single synchronous take. */
export interface OwnedJoinLink {
  /** The request's user code. Never approve it without {@link take}: without the secret it is not this request. */
  readonly code: string;
  /** Why the link ended, or `undefined` while it waits or once it was taken. */
  readonly ended: JoinLinkEnd | undefined;
  /**
   * Hand the secret over, once, at the moment it is used. It returns `{ secret, deadline }` only while the link waits
   * and its deadline is still ahead; then this owner stops watching, and the taker owns the bytes and must zero them.
   * Otherwise it ends the link (zeroing the secret) and returns `undefined`; {@link ended} says why. Call it in the same
   * task as the hand-over, after any await, never before one.
   */
  take(): { secret: Uint8Array; deadline: number } | undefined;
  /** Runs once if the link ends before it is taken, after the secret is zeroed. The latest handler wins. */
  onEnd(handler: (why: JoinLinkEnd) => void): void;
}

/** Every owned link still waiting, so the end of a session reaches each one. */
const waiting = new Set<(why: JoinLinkEnd) => void>();

/**
 * Own a link's `secret` until `deadline` (a `Date.now()` time). The bytes are zeroed when the link ends: the deadline
 * passes (checked by a timer, and again whenever the page is shown or made visible, since timers stop while a page is
 * frozen), the page is put away (`pagehide`, handled synchronously, so a page restored from the back-forward cache
 * never finds the secret), or {@link leaveDeviceApproval} runs.
 */
export function ownJoinLink(code: string, secret: Uint8Array, deadline: number): OwnedJoinLink {
  let ended: JoinLinkEnd | undefined;
  let taken = false;
  let handler: ((why: JoinLinkEnd) => void) | undefined;
  const stop = (): void => {
    waiting.delete(end);
    clearTimeout(timer);
    removeEventListener("pagehide", hidden);
    removeEventListener("pageshow", recheck);
    document.removeEventListener("visibilitychange", recheck);
  };
  function end(why: JoinLinkEnd): void {
    if (ended || taken) return;
    ended = why;
    stop();
    secret.fill(0);
    handler?.(why);
  }
  const hidden = (): void => end("pagehide");
  const recheck = (): void => {
    if (Date.now() >= deadline) end("expired");
  };
  const timer = setTimeout(recheck, Math.max(0, deadline - Date.now()));
  waiting.add(end);
  addEventListener("pagehide", hidden);
  addEventListener("pageshow", recheck);
  document.addEventListener("visibilitychange", recheck);
  return {
    code,
    get ended() { return ended; },
    take() {
      recheck();
      if (ended || taken) return undefined;
      taken = true;
      stop();
      return { secret, deadline };
    },
    onEnd(next) { handler = next; },
  };
}

/** How the showing approval screen ends quietly, or `undefined` when none holds a secret. */
let leave: (() => void) | undefined;

/** The approval screen registers how it ends quietly while it holds a link's secret; a newer one replaces it. */
export function holdApprovalScreen(quietEnd: () => void): void {
  leave = quietEnd;
}

/** The approval let its secret go another way: forget it, unless a newer one registered since. */
export function releaseApprovalScreen(quietEnd: () => void): void {
  if (leave === quietEnd) leave = undefined;
}

/**
 * End every holder of a join-link secret on this page, synchronously and without drawing: each waiting
 * {@link OwnedJoinLink} ends as `"session"` (its secret zeroed, its handler told), and the showing approval screen is
 * aborted, its copy wiped and its timers stopped. Call it when the session ends, before drawing sign-in.
 */
export function leaveDeviceApproval(): void {
  for (const end of [...waiting]) end("session");
  endShowingApproval();
}

/**
 * End only the showing approval screen, quietly, leaving waiting links alone: a new approval screen calls it before it
 * draws, so two never hold secrets at once.
 */
export function endShowingApproval(): void {
  const quietEnd = leave;
  leave = undefined;
  quietEnd?.();
}
