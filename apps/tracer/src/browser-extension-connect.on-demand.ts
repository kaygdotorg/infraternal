// SPDX-License-Identifier: AGPL-3.0-only
/**
 * "Connect this browser" (#580, J1879): the real controller behind the Browser Extension rows in Settings.
 *
 * It walks the steps the extension and the server already define; it adds no crypto and no server route of its own:
 *
 *   connect     bridge `identity`  →  POST /approve {public_key}  →  bridge `redeem {ticket}`
 *   check       bridge `status`    →  POST /status {id}
 *   disconnect  POST /revoke {id}  →  bridge `disconnect {id}` (key and host access; `signed-out {id}` on an older extension)
 *
 * Approving is an ordinary admin change, so the server wants the browser admin window (a passkey tap within the
 * configured minutes). When the window has closed it answers 428; the controller asks for the tap in place through
 * `confirm` (the same passkey sheet every other admin change uses), then repeats the request once. It never fails
 * silently: a refused tap or a second 428 shows the "refused" sentence with a Try again.
 *
 * The server keeps neither a profile name nor a date, so the browser name and the day of connecting are remembered on
 * this device (`localStorage`, one small record keyed by the profile id) and shown from there.
 *
 * Battery: nothing here runs on a timer or listens while idle. A check happens when the page is drawn and after a press;
 * the bridge itself holds a one-shot deadline per request (`tab.ts`).
 *
 * Ordering invariant: only the newest thing shown wins. Every check and every press takes the next number from `seq`;
 * a check's answer is shown only if no later check or press started meanwhile and no press is running. A check can wait
 * up to the bridge deadline, so without this its late answer ("Not found") could overwrite what a press, or the check
 * the extension's arrival started, already showed.
 */
import { onExtensionPresent, requestBrowserProfile, type ProfileRequest } from "../../browser-extension/src/tab";
import type { ExtensionActions, ExtensionController, ExtensionProblem, ExtensionState } from "./browser-extension-row";

/** The path prefix of the server's profile routes (`extension_profiles.rs`). */
const ROUTE = "/v1/mesh/browser-extension";
/** Where this device remembers which browser it linked, and when. */
export const RECORD_KEY = "infraternal.browser-extension";
/** Where the unpacked build is explained: the docs page of this server (the zip is pinned to one server, so none is served). */
export const STEPS_URL = "/docs/you/browser-extension/";

/** What this device remembers about its link. */
interface LinkRecord { id: string; at: number; browser: string }

/** Everything the controller touches outside itself, so a unit test can stand in for the page. */
export interface ConnectDeps {
  /** One operation on the extension (`tab.ts`). */
  bridge(request: ProfileRequest): Promise<unknown>;
  /** The page's own `fetch`; same-origin, with the session cookie. */
  fetch(input: string, init: RequestInit): Promise<Response>;
  /** Asks for the passkey tap in place and returns when the fresh sign-in is in use. */
  confirm(): Promise<void>;
  storage: Pick<Storage, "getItem" | "setItem" | "removeItem">;
  now(): number;
  /** "Chrome", "Firefox", "Edge"…, from the browser itself. */
  browser(): string;
  /**
   * Calls `listener` when the extension's bridge arrives in this already-open page (access was just granted, or the
   * extension was reloaded). Returns the remover. Optional: a double without it simply never hears one.
   */
  onPresent?(listener: () => void): () => void;
  /**
   * Calls `listener` when this page becomes visible again. The extension answers only visible pages, so a check made
   * while the person was on another tab (the setup page, say) is repeated when they come back. Returns the remover.
   */
  onVisible?(listener: () => void): () => void;
}

/** Brand words a browser reports that are not its own name: the engine, and the deliberately odd filler brand. */
const NOT_A_NAME = /^(Chromium|.*Not.?A.?Brand.*)$/i;
/** Brand names that read better short, as people say them. */
const SHORT_NAME: Readonly<Record<string, string>> = { "Google Chrome": "Chrome", "Microsoft Edge": "Edge" };

/**
 * The name of the browser this page runs in, in the words a person uses.
 *
 * Chromium-based browsers name themselves in `navigator.userAgentData.brands` (pass it as `brands`), next to the
 * engine and a filler brand; their user-agent string all says "Chrome". So the brand list wins when it names a
 * browser, then plain "Chromium" when it names only the engine, then the user-agent string (Firefox and Safari have
 * no brand list).
 */
export function browserName(agent: string, brands: readonly { brand: string }[] = []): string {
  const own = brands.map((entry) => entry.brand).find((brand) => !NOT_A_NAME.test(brand.trim()));
  if (own) return SHORT_NAME[own] ?? own;
  if (brands.some((entry) => entry.brand === "Chromium")) return "Chromium";
  if (/Firefox\//.test(agent)) return "Firefox";
  if (/Edg\//.test(agent)) return "Edge";
  if (/Chrome\//.test(agent)) return "Chrome";
  return "This browser";
}

/** A day as a person writes it: "5 Dec 2026". */
const day = (ms: number): string => new Date(ms).toLocaleDateString("en-GB", { day: "numeric", month: "short", year: "numeric" });

/** A sentence-less failure: why the steps stopped, in the few ways a person can act on. */
class Stop extends Error { constructor(readonly problem: ExtensionProblem) { super(problem); } }

/** Reads one JSON object, or nothing. */
const objectOf = (value: unknown): Record<string, unknown> | undefined =>
  typeof value === "object" && value !== null ? value as Record<string, unknown> : undefined;

/** The real controller: state, the actions, and a `dispose` that drops its listeners. */
export function createExtensionConnect(deps: ConnectDeps): ExtensionController & { dispose(): void; refresh(): Promise<void> } {
  let state: ExtensionState = { kind: "checking" };
  let busy = false;
  let gone = false;
  /** The number of the newest check or press; see the ordering invariant above. */
  let seq = 0;
  const listeners = new Set<() => void>();
  const set = (next: ExtensionState): void => { if (gone) return; state = next; for (const l of [...listeners]) l(); };

  /** One POST to a profile route. Always the page's session; never `redirect: follow`. */
  const post = (action: string, body: unknown): Promise<Response> => deps.fetch(`${ROUTE}/${action}`, {
    method: "POST", credentials: "same-origin", redirect: "error", cache: "no-store",
    signal: AbortSignal.timeout(8000), headers: { "content-type": "application/json" }, body: JSON.stringify(body),
  });
  const record = (): LinkRecord | undefined => {
    try {
      const raw = objectOf(JSON.parse(deps.storage.getItem(RECORD_KEY) ?? "null"));
      return typeof raw?.id === "string" && typeof raw.at === "number" && typeof raw.browser === "string" ? { id: raw.id, at: raw.at, browser: raw.browser } : undefined;
    } catch { return undefined; }
  };

  /** What the extension and the server say now, without showing it: missing, ready, connected or an error. */
  const probe = async (): Promise<ExtensionState> => {
    let local: Record<string, unknown> | undefined;
    try { local = objectOf(await deps.bridge({ type: "status" })); } catch { return { kind: "missing" }; }
    const id = typeof local?.id === "string" ? local.id : undefined;
    if (!id) return { kind: "ready" };
    let known: Response;
    try { known = await post("status", { id }); } catch { return { kind: "error", problem: "unreachable" }; }
    void known.body?.cancel().catch(() => undefined);
    if (known.status === 404 || known.status === 401) return { kind: "ready" };
    if (!known.ok) return { kind: "error", problem: "refused" };
    const mine = record();
    const at = mine?.id === id ? mine : { id, at: deps.now(), browser: deps.browser() };
    if (at !== mine) deps.storage.setItem(RECORD_KEY, JSON.stringify(at));
    // The name is always this browser's own, read now: an older record may hold the less precise name of an earlier build.
    return { kind: "connected", browser: deps.browser(), since: day(at.at), paused: local?.paused === true };
  };
  /** Shows what `probe` found, unless a later check or a press has started since (the ordering invariant). */
  const check = async (): Promise<void> => {
    const mine = ++seq;
    const found = await probe();
    if (mine === seq && !busy) set(found);
  };
  /** Starts a press: claims `busy` and makes every check still in flight stale. False when a press is already running. */
  const begin = (): boolean => {
    if (busy) return false;
    busy = true;
    seq++;
    return true;
  };

  /** The approval ticket. A closed admin window (428) asks for the tap once and repeats the request. */
  const approve = async (publicKey: string): Promise<string> => {
    const attempt = async (): Promise<Response> => post("approve", { public_key: publicKey });
    let response = await attempt();
    if (response.status === 428) {
      void response.body?.cancel().catch(() => undefined);
      try { await deps.confirm(); } catch { throw new Stop("passkey"); }
      response = await attempt();
    }
    // Still 428 after a confirmed tap: the window did not open, which is the same "tap not confirmed" for the person.
    if (response.status === 428) throw new Stop("passkey");
    if (response.status === 429) throw new Stop("limit");
    if (!response.ok) throw new Stop("refused");
    const ticket = objectOf(await response.json())?.ticket;
    if (typeof ticket !== "string") throw new Stop("refused");
    return ticket;
  };

  const connect = async (): Promise<void> => {
    if (!begin()) return;
    try {
      set({ kind: "connecting" });
      // A profile may already exist (an earlier try got as far as the extension): show what is true instead of enrolling twice.
      const now = await probe();
      if (now.kind !== "ready") { set(now); return; }
      let publicKey: unknown;
      try { publicKey = objectOf(await deps.bridge({ type: "identity" }))?.publicKey; } catch { throw new Stop("unreachable"); }
      if (typeof publicKey !== "string") throw new Stop("unreachable");
      const ticket = await approve(publicKey);
      let result: unknown;
      try { result = await deps.bridge({ type: "redeem", ticket }); } catch { throw new Stop("unreachable"); }
      const id = objectOf(result)?.id;
      if (typeof id !== "string") throw new Stop("refused");
      const link = { id, at: deps.now(), browser: deps.browser() };
      deps.storage.setItem(RECORD_KEY, JSON.stringify(link));
      set({ kind: "connected", browser: link.browser, since: day(link.at) });
    } catch (error) {
      set({ kind: "error", problem: error instanceof Stop ? error.problem : "unreachable" });
    } finally { busy = false; }
  };

  const disconnect = async (): Promise<void> => {
    if (!begin()) return;
    try {
      const id = objectOf(await deps.bridge({ type: "status" }))?.id;
      let released = false;
      if (typeof id === "string") {
        const gone = await post("revoke", { id });
        void gone.body?.cancel().catch(() => undefined);
        // 404: the server already forgot it. The key in the extension still goes.
        if (!gone.ok && gone.status !== 404) throw new Stop("refused");
        // Disconnect forgets the key and gives back this server's host access. An extension from before #784 refuses the
        // request type; it still forgets the key on `signed-out` and keeps serving this page.
        released = await deps.bridge({ type: "disconnect", id })
          .then(() => true, () => deps.bridge({ type: "signed-out", id }).then(() => false));
      }
      deps.storage.removeItem(RECORD_KEY);
      // Once the extension gave the access back, this page no longer reaches it: say so now rather than probing, since a
      // probe could still be answered in the moment before the extension lets go and would offer a Connect that fails.
      set({ kind: released ? "missing" : "ready" });
    } catch (error) {
      set({ kind: "error", problem: error instanceof Stop ? error.problem : "unreachable" });
    } finally { busy = false; }
  };

  // The extension arrived while the page was open (the person just allowed it), or the page became visible again: look
  // again, unless a press is running or the rows already show a linked or linkable browser. A check still in flight is
  // replaced, not waited for: it may have asked before the bridge existed and would only time out to "Not found".
  const lookAgain = (): void => {
    if (busy || gone || state.kind === "connected" || state.kind === "ready") return;
    if (state.kind === "error" && state.problem !== "unreachable") return;
    set({ kind: "checking" });
    void check();
  };
  const stopPresent = deps.onPresent?.(lookAgain);
  const stopVisible = deps.onVisible?.(lookAgain);

  /** Lift a pause. The pause lives in the extension only, so the server is not asked; the rows then show what is true. */
  const resume = async (): Promise<void> => {
    if (!begin()) return;
    try {
      const id = objectOf(await deps.bridge({ type: "status" }))?.id;
      if (typeof id !== "string") throw new Stop("refused");
      await deps.bridge({ type: "resume", id });
      set(await probe());
    } catch (error) {
      set({ kind: "error", problem: error instanceof Stop ? error.problem : "unreachable" });
    } finally { busy = false; }
  };

  const actions: ExtensionActions = {
    downloadUrl: STEPS_URL,
    resume: () => { void resume(); },
    connect: () => { void connect(); },
    disconnect: () => { void disconnect(); },
    recheck: () => { if (busy) return; set({ kind: "checking" }); void check(); },
  };
  return {
    state: () => state,
    subscribe(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    actions,
    refresh: check,
    dispose() { gone = true; listeners.clear(); stopPresent?.(); stopVisible?.(); },
  };
}

/** The controller for this page: the real bridge, the page's `fetch` and the product's passkey ask. */
export function createPageExtensionConnect(confirm: () => Promise<void>): ReturnType<typeof createExtensionConnect> {
  return createExtensionConnect({
    bridge: requestBrowserProfile,
    fetch: (input, init) => fetch(input, init),
    confirm,
    storage: localStorage,
    onPresent: onExtensionPresent,
    onVisible: (listener) => {
      const shown = (): void => { if (document.visibilityState === "visible") listener(); };
      document.addEventListener("visibilitychange", shown);
      return () => document.removeEventListener("visibilitychange", shown);
    },
    now: () => Date.now(),
    browser: () => browserName(navigator.userAgent, (navigator as Navigator & { userAgentData?: { brands?: { brand: string }[] } }).userAgentData?.brands),
  });
}
