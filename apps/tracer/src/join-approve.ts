// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The tab's answer to a device's join link, from the Approve tap to the device's commit (contracts/join-link.md §7
 * steps 3 and 5, D533, #801 L1).
 *
 * D533 lets the tab approve a join link with the admin key it holds from setup, until the browser extension can hold
 * an admin key and takes over. This module is the loop around that one answer; it signs nothing itself:
 *
 * 1. {@link JoinEngine.unlock}: one passkey tap that binds this person to the request and opens their signing key in
 *    the roster signer module.
 * 2. {@link JoinEngine.roster}: this tab's verified roster head, read fresh.
 * 3. {@link JoinSigner.answer}: the signer module checks the link again, picks the operation from that head, refuses
 *    if it is not the one the person approved, and signs it (or, for a device already listed, sends the anchor only).
 * 4. `link-propose`, then `link-status` long polls until the device's change commits, the anchor is taken, or the
 *    request ends.
 * 5. When the roster moved before the keeper ordered the answer (`stale`), steps 2–4 again on the newer head, which
 *    the browser peer verifies itself. At most {@link MAX_RESIGNS} times per request, as the server also enforces;
 *    then "kept changing".
 *
 * Secrets: the link's secret `s` is the screen's one copy, which the screen owns and wipes when it goes. This module
 * never keeps a copy across an await: it copies `s` only at the synchronous signing call and zeroes that copy before the
 * call returns, so leaving the page mid-wait leaves nothing here to wipe. Every wait (the tap, a roster read, the server)
 * stops when the request's signal aborts, and a signer or roster head that arrives after that is let go at once. The
 * signer, with the key, is freed on every path out, so no key outlives the request.
 *
 * Trust: nothing the server says ends an approval as done by itself. Each status is read against its exact shape, a
 * status that names another operation than the one approved fails closed, and "committed", "rejoined" or "anchored" is believed
 * only once this tab's own freshly verified roster shows the device live with exactly its offer (#801).
 */
import type { JoinEngine, JoinFields, JoinRoster, JoinSigner } from "./join-engine";
import { JoinEngineError } from "./join-engine";

/** How many times one request may be signed again after the roster moved (`MAX_RESIGNS` in infraternal-sign-in). */
export const MAX_RESIGNS = 3;

/** How many fresh roster reads may look for the device after the server says it is done. */
const CONFIRM_READS = 3;
/** The wait between those reads, for a roster head that lags the server's commit by a moment. */
const CONFIRM_WAIT_MS = 1000;

/**
 * The operations a person approves: a change the device signs. Never an anchor: the server refuses one in L1 (slice c,
 * join-link-wire §5), so {@link approveJoinLink} refuses it before any tap (#801).
 */
export type ApprovedOperation = "add" | "replace";

/** How an approval ended. */
export type JoinApproveResult =
  /**
   * The device's change committed and this tab's roster shows it. `rejoined` is set when an add brought back a
   * device the server already had a row for (its commit carried `"rejoined": true`): the screen then says it is back
   * rather than new. When the owner asked for the device to be the infraternal agent on your server, a result is done
   * only with that mark written: the server adds the device together with the mark or not at all (#901, #1106).
   */
  | { done: true; operation: ApprovedOperation; rejoined?: true }
  /** It didn't, and why. */
  | { done: false; reason: JoinApproveFailure };

/**
 * Why an approval stopped:
 * - `kept-changing`: the roster moved more than {@link MAX_RESIGNS} times;
 * - `server-agent-unmarked`: the owner asked for the device to be the infraternal agent on your server and the server
 *   couldn't record that with it, so it refused the device (#1106);
 * - `ended`: the request expired, the server let it go, or it answered something this page can't believe;
 * - `refused`: the keeper refused the device's change;
 * - `anchor-refused`: the server ended an anchor-only answer (#801 L1 slice c r3, join-link-wire §5): a device already
 *   in the roster can't be trusted again from a link, and is removed and set up again instead;
 * - `cancelled`: the person left the page.
 */
export type JoinApproveFailure = "kept-changing" | "ended" | "refused" | "anchor-refused" | "server-agent-unmarked" | "cancelled";

/**
 * The way out for a device the roster already has, byte for byte the server's `anchor_refused_text` (slice c r3e, final
 * for the release): start over, which joins the device again as a new one. It works on an interrupted join too; on an
 * installed device, `up` itself answers with the steps to uninstall first. `address` is the server's public address,
 * the one `up <address>` takes ({@link commandAddress}). Nothing in Devices can remove such a device yet (#1008), so the sentence never names it.
 */
export const anchorRefusedText = (address: string): string =>
  `This device is already in your roster, and it can't be trusted again from here. To join it again as a new device, run sudo infraternal up ${address} --start-over on it.`;

/**
 * A server address fit to stand in a command a person copies into a root shell: `https://`, then a host of DNS labels
 * (lowercase letters, digits and inner hyphens, at most 253 characters) or a bracketed IPv6 literal, then an optional
 * numeric port, and nothing else. No shell syntax can pass: no `;`, `$`, backquote, `|`, `&`, `<`, `>`, quote, space or
 * newline. `url.origin` alone is not that check (#801): a URL parser keeps some of those in a host.
 */
const COMMAND_ADDRESS = /^https:\/\/(?=[^:]{1,253}(?::|$)|\[)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:.]+\])(?::[0-9]{1,5})?$/;

/**
 * The address for {@link anchorRefusedText}, as it stands in the command: this page's own origin when it passes
 * {@link COMMAND_ADDRESS}, else `undefined`. The page never takes the address from the server's message (#801): this
 * origin is the same value by construction: the server fills its sentence with its configured primary https origin,
 * the only origin its browser routes and passkeys accept, and the edge routes by name without ending TLS (D537).
 *
 * A bracketed IPv6 origin comes back in single quotes: shell pathname expansion would treat the brackets as a
 * pattern, and the command would fail or run with another word. The check above allows no quote inside, so the
 * quoting can't be broken out of. A name stays bare, so the common case is the server's sentence byte for byte.
 */
export function commandAddress(origin: string): string | undefined {
  if (!COMMAND_ADDRESS.test(origin)) return undefined;
  return origin.includes("[") ? `'${origin}'` : origin;
}

/** The relay's state as `link-propose` and `link-status` answer it, once read by {@link readStatus}. */
export interface LinkStatus {
  state: "approved" | "waiting_host" | "stale" | "committed" | "anchored" | "ended";
  resigns_left?: number;
  reason?: string;
  /** On `committed` only: the change brought back a device the server already had a row for (join-link-wire §5, §9). */
  rejoined?: true;
  /**
   * On `committed` only, when the owner asked for it: the server wrote the infraternal-agent-on-your-server mark with the
   * device (#901). The server sends only `true` (#1106); anything else on a commit the owner asked a mark for fails closed.
   */
  server_agent_marked?: boolean;
}

/** The server calls the loop makes: `link-propose` and a `link-status` long poll. Each answer is unread JSON. */
export interface LinkTransport {
  propose(body: Record<string, string>, signal: AbortSignal): Promise<unknown>;
  status(code: string, signal: AbortSignal): Promise<unknown>;
}

/**
 * The states a relay can be in (contracts/join-link.md §7, `link-status`). Every other word fails closed in
 * {@link readStatus}. A returning device is not a state of its own: it is `committed` with `"rejoined": true`
 * (join-link-wire §5, #801 L1 slice c r3c).
 */
const STATES: ReadonlySet<string> = new Set(["approved", "waiting_host", "stale", "committed", "anchored", "ended"]);

/**
 * A server answer read against its exact shape: an object whose `state` is one of {@link STATES}, with an optional
 * whole, non-negative `resigns_left`, an optional string `reason` and an optional boolean `rejoined`, which may be
 * `true` only on `committed`. Anything else (null, a new state, a wrong type, `rejoined` on another state) is
 * `undefined`, which the loop treats as the request ending: it fails closed, never retries with the secret.
 */
export function readStatus(value: unknown): LinkStatus | undefined {
  if (typeof value !== "object" || value === null) return undefined;
  const { state, resigns_left: resignsLeft, reason, rejoined, server_agent_marked: serverAgentMarked } = value as Record<string, unknown>;
  if (typeof state !== "string" || !STATES.has(state)) return undefined;
  if (resignsLeft !== undefined && !(Number.isInteger(resignsLeft) && (resignsLeft as number) >= 0)) return undefined;
  if (reason !== undefined && typeof reason !== "string") return undefined;
  if (rejoined !== undefined && typeof rejoined !== "boolean") return undefined;
  if (rejoined === true && state !== "committed") return undefined;
  if (serverAgentMarked !== undefined && typeof serverAgentMarked !== "boolean") return undefined;
  if (serverAgentMarked !== undefined && state !== "committed") return undefined;
  return {
    state: state as LinkStatus["state"],
    ...(resignsLeft === undefined ? {} : { resigns_left: resignsLeft as number }),
    ...(reason === undefined ? {} : { reason }),
    ...(rejoined === true ? { rejoined: true as const } : {}),
    ...(serverAgentMarked === undefined ? {} : { server_agent_marked: serverAgentMarked }),
  };
}

/** What one approval needs. */
export interface JoinApproveRequest {
  /** The request's user code. */
  code: string;
  /**
   * The link's 32-byte secret: the screen's copy, which the screen owns and wipes. It is read only at the synchronous
   * signing call; it is not zeroed here, so a passkey prompt the person closed can be tried again.
   */
  secret: Uint8Array;
  /** The server's bytes for the request. */
  fields: JoinFields;
  /** The operation the screen showed and the person approved. */
  operation: ApprovedOperation;
  /** This page's own `location.origin`. */
  origin: string;
  /** Called once the first answer is out: the screen says it is waiting for the device. */
  onSent?: () => void;
  /** Aborts when the request ends on the page (the person leaves, the deadline, `pagehide`). */
  signal: AbortSignal;
  /**
   * When the page stops holding the secret (a `Date.now()` time). Checked again at every use of the secret and before
   * every send, so a timer that never ran (a frozen page, a sleeping phone) can't stretch it (#801).
   */
  deadline: number;
  /** Record the committed host as the infraternal agent on your server (setup step or the owner's join approval choice, #901). */
  ownDevice?: boolean;
}

/** The request's deadline passed at a use of the secret: the loop stops as if the request ended. */
class PastDeadline extends Error {}

/** Throw when `request` ended on the page or is past its deadline; called before every use of the secret and send. */
function stillLive(request: JoinApproveRequest): void {
  request.signal.throwIfAborted();
  if (Date.now() >= request.deadline) throw new PastDeadline("the join link's deadline passed");
}

/** Unpadded base64url, as every link field travels. */
function b64u(bytes: Uint8Array): string {
  let text = "";
  for (const byte of bytes) text += String.fromCharCode(byte);
  return btoa(text).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/u, "");
}

/**
 * `work`, given up the moment `signal` aborts. A value `work` yields after that is handed to `drop` (free a signer,
 * release a roster head), so nothing it holds outlives the request even when the call itself can't be stopped.
 */
export function untilAborted<T>(work: Promise<T>, signal: AbortSignal, drop: (late: T) => void): Promise<T> {
  return new Promise<T>((resolve, reject) => {
    const abort = (): void => reject(signal.reason ?? new DOMException("aborted", "AbortError"));
    if (signal.aborted) abort();
    else signal.addEventListener("abort", abort, { once: true });
    work.then((value) => {
      signal.removeEventListener("abort", abort);
      if (signal.aborted) drop(value);
      else resolve(value);
    }, (error: unknown) => {
      signal.removeEventListener("abort", abort);
      reject(error);
    });
  });
}

/** Wait `ms`, or stop when `signal` aborts. */
function pause(ms: number, signal: AbortSignal): Promise<void> {
  return untilAborted(new Promise<void>((done) => setTimeout(done, ms)), signal, () => undefined);
}

/**
 * Run `sign` with a copy of the screen's secret made right now, zeroed before this returns. It is synchronous on purpose:
 * no await can come between the copy and its wipe.
 */
function withSecret<T>(request: JoinApproveRequest, sign: (secret: Uint8Array) => T): T {
  stillLive(request);
  const secret = request.secret.slice();
  try {
    return sign(secret);
  } finally {
    secret.fill(0);
  }
}

/** A freshly verified roster head, read for this request within its deadline; released at once if the request ended meanwhile. */
function freshRoster(engine: JoinEngine, signal: AbortSignal, deadline: number): Promise<JoinRoster> {
  return untilAborted(engine.roster(signal, deadline), signal, (late) => late.release());
}

/**
 * Answer once on a freshly verified head and send it. The head is kept ({@link JoinRoster.publish}) since an answer is
 * made on it, and released whatever happens.
 */
async function answerOnce(engine: JoinEngine, signer: JoinSigner, request: JoinApproveRequest, transport: LinkTransport): Promise<unknown> {
  const roster = await freshRoster(engine, request.signal, request.deadline);
  let body: Record<string, string>;
  try {
    await roster.publish();
    stillLive(request);
    const answer = withSecret(request, (secret) => signer.answer(secret, request.fields, roster, request.origin, request.operation));
    body = {
      code: request.code,
      pin: b64u(answer.pin),
      genesis_digest: b64u(answer.genesisDigest),
      ...(answer.proposal
        ? { proposal: b64u(answer.proposal), tag_approver: b64u(answer.tag) }
        : { tag_anchor: b64u(answer.tag) }),
    };
  } finally {
    roster.release();
  }
  stillLive(request);
  return transport.propose(body, request.signal);
}

/**
 * Whether this tab's own verified roster shows the device live with exactly its offer: the signer answers "anchor" on a
 * fresh head only then (§7 "Which operation"), and refuses with `changed` otherwise. The answer is thrown away; nothing
 * is sent. A head that lags the server's commit is read again a few times before the page gives up.
 */
async function deviceIsLive(engine: JoinEngine, signer: JoinSigner, request: JoinApproveRequest): Promise<boolean> {
  for (let read = 0; read < CONFIRM_READS; read += 1) {
    if (read > 0) await pause(CONFIRM_WAIT_MS, request.signal);
    const roster = await freshRoster(engine, request.signal, request.deadline);
    try {
      withSecret(request, (secret) => signer.answer(secret, request.fields, roster, request.origin, "anchor"));
      // A head that shows the device live is the newest this tab trusts: keep it.
      await roster.publish();
      return true;
    } catch (error: unknown) {
      if (!(error instanceof JoinEngineError && error.failure === "changed")) throw error;
    } finally {
      roster.release();
    }
  }
  return false;
}


/**
 * Approve a device's join link: tap, sign, send, and follow the request to its end (module docs). Rejects only with
 * the engine's refusals and the tap's errors (the screen says them); every server outcome resolves.
 */
export async function approveJoinLink(engine: JoinEngine, transport: LinkTransport, request: JoinApproveRequest): Promise<JoinApproveResult> {
  let signer: JoinSigner | undefined;
  // An anchor is never answered from here, whatever a caller passes: no tap, no signing, nothing sent.
  if ((request.operation as string) !== "add" && (request.operation as string) !== "replace") return { done: false, reason: "anchor-refused" };
  try {
    stillLive(request);
    signer = await untilAborted(engine.unlock(request.code, request.signal, request.deadline, request.ownDevice), request.signal, (late) => late.free());
    let resigns = 0;
    let status = readStatus(await answerOnce(engine, signer, request, transport));
    request.onSent?.();
    for (;;) {
      stillLive(request);
      if (!status) return { done: false, reason: "ended" };
      switch (status.state) {
        case "committed":
        case "anchored": {
          // Only a commit finishes a change ("anchored" never does), and only once this tab sees the device live.
          if (status.state !== "committed") return { done: false, reason: "ended" };
          // The server says `rejoined` only for an add to a device it already had a row for (join_link.rs, §9). On any
          // other answer it can't be true, so the answer fails closed before anything is confirmed (#801).
          if (status.rejoined === true && request.operation !== "add") return { done: false, reason: "ended" };
          if (!await deviceIsLive(engine, signer, request)) return { done: false, reason: "ended" };
          // The confirming head's save can finish after the deadline: past it, nothing is reported done (#801).
          stillLive(request);
          // Asked for the mark, a commit counts only with an explicit `true`: the server adds the device together with
          // the mark or refuses it, so a commit without it is never shown as success (#901, #1106).
          if (request.ownDevice === true && status.server_agent_marked !== true) return { done: false, reason: "server-agent-unmarked" };
          // A commit for a device the server already had a row for (§9) says so with `rejoined`; the success view then
          // says the device is back. Its absence (a fresh device) is the ordinary success (#801 L1 slice c r3c).
          return {
            done: true,
            operation: request.operation,
            ...(status.rejoined === true ? { rejoined: true as const } : {}),
          };
        }
        case "stale":
          if (resigns >= MAX_RESIGNS || status.resigns_left === 0) return { done: false, reason: "kept-changing" };
          resigns += 1;
          status = readStatus(await answerOnce(engine, signer, request, transport));
          continue;
        case "ended": {
          const reason: JoinApproveFailure = status.reason === "roster_kept_changing" ? "kept-changing"
            : status.reason === "refused" ? "refused"
              : status.reason === "anchor_refused" ? "anchor-refused"
                : status.reason === "server_agent_unmarked" ? "server-agent-unmarked"
                  : "ended";
          // The server's `message` is never read: the page says its own sentence from its own origin (#801).
          return { done: false, reason };
        }
        case "approved":
        case "waiting_host":
          status = readStatus(await transport.status(request.code, request.signal));
          continue;
      }
    }
  } catch (error: unknown) {
    if (request.signal.aborted) return { done: false, reason: "cancelled" };
    if (error instanceof PastDeadline) return { done: false, reason: "ended" };
    // The engine found the deadline passed at the tap or the signer (a step that outlived it): the request is over.
    if (error instanceof JoinEngineError && error.failure === "ended") return { done: false, reason: "ended" };
    // Once the tap gave a signer, only the engine's own refusals are said as such. Anything else (a relay or roster
    // call that failed, a server answer that didn't decode, the session gone) can't be tried again with this secret:
    // the request ends here and the screen lets the secret go (#801). Before the tap, an error is the
    // tap's, which the person may try again.
    if (signer && !(error instanceof JoinEngineError)) return { done: false, reason: "ended" };
    throw error;
  } finally {
    signer?.free();
  }
}

/** The `post` the transport sends with (`auth.ts`). */
type Post = <Result>(action: string, body: unknown, headers?: Readonly<Record<string, string>>, signal?: AbortSignal) => Promise<Result>;

/**
 * The server's link calls over `post`. `link-status` asks the server to hold the answer up to 10 seconds (`Prefer:
 * wait=10`). A relay the server no longer holds for this session (401 or 403: the request ended, or the server
 * restarted and forgot it) is the request ending, not an error the person can act on.
 */
export function linkTransport(post: Post, isGone: (error: unknown) => boolean): LinkTransport {
  const ended = (error: unknown): unknown => {
    if (isGone(error)) return { state: "ended", reason: "expired" };
    throw error;
  };
  return {
    propose: (body, signal) => post<unknown>("link-propose", body, {}, signal).catch(ended),
    status: (code, signal) => post<unknown>("link-status", { code }, { Prefer: "wait=10" }, signal).catch(ended),
  };
}
