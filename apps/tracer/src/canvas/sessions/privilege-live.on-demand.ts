// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The signed-in product's `PrivilegeService` (#824): it raises a host's rootless infraternal agent to the root one through the
 * server's `/remote/hosts/privilege/*` endpoints (D274, D376, #399), for the owner who manages that host.
 *
 * One try, in order:
 * 1. `probe` asks the host how this person becomes root there (passwordless sudo, sudo, doas or su) and whether the two-try
 *    wait applies. Nothing is reserved.
 * 2. `prepare`, called when the password step shows, opens the server's attempt (`begin`): the attempt id, the host's one-use
 *    seal key and the passkey request bound to that attempt (D430). Doing it early lets the passkey prompt open straight from
 *    the person's tap, which mobile Safari requires.
 * 3. `attempt` starts the passkey prompt first (still inside the tap), seals the password to the host's key in the page
 *    (`privilege-seal.ts`) and sends only the sealed bytes with the proof (`finish`). The server can't read them and the
 *    password never leaves the page any other way: it is not stored, logged, put in a URL or kept after the call.
 * 4. Once the host has become root, `status` is followed until the root infraternal agent has taken over (`done`) or the
 *    install was put back (`rolled-back`). The host list then reports the host as `rootful`.
 *
 * An attempt that the person abandons (the pane closes, the passkey prompt is dismissed) is given back with `cancel`, so the
 * host is free again at once instead of after the attempt's lifetime.
 */
import { credentialProof, requestOptions, type AuthStart } from "../../auth";
import { SealError, sealPassword, type SealMethod } from "../../privilege-seal";
import type { HostEntry } from "./adapter";
import { canRaise } from "./privilege-hosts";
import type { Method, Outcome, PrivilegeService, Probe, Stage } from "./privilege";

/** How long a prepared attempt is used before a fresh one is opened: the host's seal key lives 2 minutes. */
const PREPARED_FOR_MS = 90_000;
/** How often the running upgrade is checked. */
const POLL_MS = 1_000;
/**
 * The longest a `begin` waits for an attempt being given back, and a try for its own `cancel`. A cancel the network swallows
 * (a phone moving between networks) must not hold the host for ever; past this the server's attempt lifetime frees it anyway,
 * and a `begin` that is early only gets a "busy" the person can retry.
 */
const CANCEL_WAIT_MS = 5_000;
/** The longest an upgrade is followed after the host became root: the payload upload, the start and the handover. */
const FOLLOW_FOR_MS = 10 * 60_000;

/** The server's word for a way in. */
type Word = "sudo-nopasswd" | "sudo" | "doas" | "su";

/** A ready attempt from `begin`. */
interface Ready { attempt: string; word: Word; sealKey: string | null; approval: AuthStart; at: number }
/** `begin` answered with a reason not to go on. */
interface Refusal { refusal: Outcome }
/** A `prepare` in flight or done: `value` is set once it settled, so `attempt` can use it without waiting. */
interface Prepared { promise: Promise<Ready | Refusal>; value?: Ready | Refusal }

/** What the service needs from the product. */
export interface LivePrivilegeDeps {
  /** The admitted hosts, with their mode and platform. */
  hosts(): readonly HostEntry[];
  /** Called when the host list changes. Returns the remover. */
  onHostsChange(listener: () => void): () => void;
  /** The signed-in account may manage hosts (the server still decides). */
  canManage(): boolean;
  /** Replacements for the network, the passkey prompt and the poll interval, for unit tests only. The product leaves them out. */
  ports?: LivePrivilegePorts;
}

/** The outside world the service talks to; each member defaults to the real one. */
export interface LivePrivilegePorts {
  /** One POST to `/remote/hosts/privilege/<path>`. */
  post?(path: string, body: unknown): Promise<Answer>;
  /** The passkey prompt for the attempt's request. */
  passkey?(publicKey: Record<string, unknown>): Promise<unknown>;
  /** The proof `finish` takes for a passkey answer, or undefined when the answer isn't a passkey assertion. */
  proof?(credential: unknown): Record<string, unknown> | undefined;
  /** How often a running upgrade is checked, in milliseconds. */
  pollMs?: number;
  /** The longest a cancel is waited for, in milliseconds. */
  cancelWaitMs?: number;
}

/** The live service, plus whether a host is one this person could raise from here at all. */
export interface LivePrivilege extends PrivilegeService {
  /** A rootless Linux host that is online and that this account manages: the only kind the upgrade is offered for (`privilege-hosts.ts`). */
  canRaise(host: string): boolean;
}

/** A server answer: its status and its JSON body when there is one. */
export interface Answer { status: number; body: Record<string, unknown> }

/** One same-origin POST with the session cookie. Never throws for an HTTP status; a network failure is status 0. */
async function postToServer(path: string, body: unknown): Promise<Answer> {
  try {
    const response = await fetch(`/remote/hosts/privilege/${path}`, {
      method: "POST", credentials: "same-origin", cache: "no-store", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    });
    const text = response.status === 204 ? "" : await response.text();
    let parsed: unknown = {};
    try { parsed = text ? JSON.parse(text) : {}; } catch { parsed = {}; }
    return { status: response.status, body: parsed && typeof parsed === "object" ? parsed as Record<string, unknown> : {} };
  } catch {
    return { status: 0, body: {} };
  }
}

/** The pane's method for a server word. */
const methodOf = (word: Word): Method => word === "su" ? "root" : word === "doas" ? "doas" : "sudo";
/** The method named in messages (D376): sudo, doas or su. */
const wayName = (word: Word): string => word === "sudo-nopasswd" ? "sudo" : word;
/** The seal's method label for a word that takes a password. */
const sealOf = (word: Word): SealMethod | undefined => word === "sudo-nopasswd" ? undefined : word;
/** A server word, or undefined for anything else. */
const wordOf = (value: unknown): Word | undefined => value === "sudo-nopasswd" || value === "sudo" || value === "doas" || value === "su" ? value : undefined;
/** The local time a wait ends, in the person's own clock format. */
const clock = (unixSeconds: number): string => new Date(unixSeconds * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

/** Builds the product's privilege service over the server's endpoints. */
export function createLivePrivilege(deps: LivePrivilegeDeps): LivePrivilege {
  const post = deps.ports?.post ?? postToServer;
  const passkey = (ready: Ready): Promise<unknown> => deps.ports?.passkey
    ? deps.ports.passkey(ready.approval.options.publicKey)
    : navigator.credentials.get({ publicKey: requestOptions(ready.approval.options.publicKey) });
  const proofOf = deps.ports?.proof ?? ((credential: unknown) => credential instanceof PublicKeyCredential ? credentialProof(credential) : undefined);
  const pollMs = deps.ports?.pollMs ?? POLL_MS;
  const cancelWaitMs = deps.ports?.cancelWaitMs ?? CANCEL_WAIT_MS;
  const prepared = new Map<string, Prepared>();
  const entry = (id: string): HostEntry | undefined => deps.hosts().find((host) => host.id === id);
  const nameOf = (id: string): string => entry(id)?.name ?? id;
  const refused = (message: string): Outcome => ({ ok: false, reason: "refused", message });
  /** The two-try wait (D376), naming the method, so the host's own lockout is never reached. */
  const waitMessage = (id: string, word: Word | undefined, retryAfter: number): string =>
    `Two ${word ? `${wayName(word)} ` : ""}passwords didn't work on ${nameOf(id)}, so it waits before the next try. This keeps the account there from being locked. Try again after ${clock(retryAfter)}.`;

  /** Turns a `begin` or `finish` refusal word into what the person reads. */
  const refusalFor = (id: string, body: Record<string, unknown>): Outcome | undefined => {
    const host = nameOf(id);
    switch (body.outcome) {
      case "terminals": {
        const open = typeof body.open === "number" ? body.open : 0;
        return refused(open === 1
          ? `Close the open terminal on ${host} first. It would stop when the infraternal agent there moves to the system service.`
          : `Close the ${open} open terminals on ${host} first. They would stop when the infraternal agent there moves to the system service.`);
      }
      case "locked": return refused(waitMessage(id, wordOf(body.method), typeof body.retryAfter === "number" ? body.retryAfter : Date.now() / 1000));
      case "macos": return refused(typeof body.message === "string" ? body.message : `${host} is a Mac, where the infraternal agent doesn't need full access.`);
      case "wrong": return { ok: false, reason: "wrong" };
      case "timeout": return { ok: false, reason: "timeout" };
      case "offline": return { ok: false, reason: "offline" };
      case "denied": return refused(`This account isn't allowed to use ${wayName(wordOf(body.method) ?? "sudo")} on ${host}. Nothing was changed.`);
      case "mismatch": return refused(`The infraternal agent on ${host} isn't the build this server ships, so nothing ran as root. Update it, then try again.`);
      case "rootshell": return refused(`root's login shell on ${host} can't run commands, so the root password can't be used there. Nothing was changed.`);
      case "busy": return refused(`Another upgrade of ${host} is running. Try again when it has finished.`);
      case "failed": return refused(`That didn't work, and nothing was changed on ${host}. Try again.`);
      default: return undefined;
    }
  };
  /** The sentence for an HTTP refusal. */
  const statusRefusal = (id: string, status: number): Outcome =>
    status === 0 || status === 503 ? { ok: false, reason: "offline" }
      : status === 409 ? refused(`Another upgrade of ${nameOf(id)} is running. Try again when it has finished.`)
        : status === 401 ? refused("Your session has ended. Sign in again, then try again.")
          : status === 403 ? refused(`Your account can't change ${nameOf(id)}, or the passkey didn't confirm it. Nothing was changed.`)
            : status === 408 ? { ok: false, reason: "timeout" }
              : refused(`The server couldn't do that right now. Nothing was changed on ${nameOf(id)}.`);

  /**
   * Cancels sent for each host and not answered yet. The server holds one attempt per host, so a `begin` that overtook a
   * `cancel` would be refused as busy (409): `begin` waits for these first, whoever sent them (a stale prepared attempt, a
   * dismissed passkey, a seal error, the pane closing).
   */
  const givingBack = new Map<string, Promise<void>>();

  /** Opens a server attempt for `id`, once every attempt given back for it has gone. */
  const begin = async (id: string): Promise<Ready | Refusal> => {
    await givingBack.get(id);
    const answer = await post("begin", { host: id });
    if (answer.status !== 200) return { refusal: statusRefusal(id, answer.status) };
    const word = wordOf(answer.body.method);
    const approval = answer.body.approval as AuthStart | undefined;
    if (typeof answer.body.attempt === "string" && word && approval && typeof approval.ceremony === "string") {
      const sealKey = typeof answer.body.sealKey === "string" ? answer.body.sealKey : null;
      if ((word === "sudo-nopasswd") !== (sealKey === null)) return { refusal: refused(`The server's answer for ${nameOf(id)} didn't fit. Nothing was changed.`) };
      return { attempt: answer.body.attempt, word, sealKey, approval, at: Date.now() };
    }
    return { refusal: refusalFor(id, answer.body) ?? refused(`The server couldn't start this for ${nameOf(id)}. Nothing was changed.`) };
  };
  /**
   * Gives back an attempt of `id` that will not be used. The promise settles once the server has answered, or after
   * `cancelWaitMs` when it doesn't; until then the cancel is in `givingBack`, so the next `begin` for the host waits for it
   * even when the caller doesn't.
   */
  const cancel = (id: string, ready: Ready): Promise<void> => holdBegin(id, post("cancel", { attempt: ready.attempt }));
  /**
   * Settles when `work` does, whether it worked or failed, or after `cancelWaitMs` when it hangs; never rejects. The timer is
   * cleared as soon as `work` settles, so nothing is left pending.
   */
  const bounded = (work: Promise<unknown>): Promise<void> => new Promise((resolve) => {
    const timer = setTimeout(resolve, cancelWaitMs);
    const done = (): void => { clearTimeout(timer); resolve(); };
    work.then(done, done);
  });
  /**
   * Makes the next `begin` for `id` wait for `work` too (on top of what it already waits for), for at most `cancelWaitMs`.
   * Returns the same bounded wait, which never rejects: a failed or hung `work` can't keep the host's slot, and the slot is
   * always removed once its last wait has settled.
   */
  const holdBegin = (id: string, work: Promise<unknown>): Promise<void> => {
    const mine = bounded(work);
    const all = Promise.all([givingBack.get(id), mine]).then(() => undefined);
    givingBack.set(id, all);
    void all.then(() => { if (givingBack.get(id) === all) givingBack.delete(id); });
    return mine;
  };
  const isReady = (value: Ready | Refusal | undefined): value is Ready => value !== undefined && "attempt" in value;

  /** Opens (or reuses a fresh) attempt for `id`; resolves with the refusal when the host can't go on now. */
  const prepare = (id: string): Promise<Outcome | undefined> => {
    const held = prepared.get(id);
    const fresh = held && (!held.value || (isReady(held.value) && Date.now() - held.value.at < PREPARED_FOR_MS));
    if (!fresh) {
      // A stale attempt is given back first; `begin` opens the new one only once the server has let go of it.
      if (held?.value && isReady(held.value)) void cancel(id, held.value);
      const next: Prepared = { promise: begin(id) };
      next.promise = next.promise.then((value) => { next.value = value; return value; });
      prepared.set(id, next);
    }
    return prepared.get(id)!.promise.then((value) => isReady(value) ? undefined : value.refusal);
  };

  /** Waits `ms`, or less when `signal` aborts first. */
  const pause = (ms: number, signal: AbortSignal | undefined): Promise<void> => new Promise((resolve) => {
    if (signal?.aborted) { resolve(); return; }
    const done = (): void => { clearTimeout(timer); signal?.removeEventListener("abort", done); resolve(); };
    const timer = setTimeout(done, ms);
    signal?.addEventListener("abort", done, { once: true });
  });

  /**
   * Follows a started upgrade until the root infraternal agent took over, or it was put back. It stops at once when `signal`
   * aborts (nobody is watching any more) and when the server says the session ended or the account lost the host (401, 403):
   * asking again could not change either answer.
   */
  const follow = async (id: string, attempt: string, stage: ((stage: Stage) => void) | undefined, signal: AbortSignal | undefined): Promise<Outcome> => {
    const until = Date.now() + FOLLOW_FOR_MS;
    let misses = 0;
    while (Date.now() < until) {
      await pause(pollMs, signal);
      if (signal?.aborted) return { ok: false, reason: "timeout" };
      const answer = await post("status", { attempt });
      if (signal?.aborted) return { ok: false, reason: "timeout" };
      if (answer.status === 401 || answer.status === 403) return statusRefusal(id, answer.status);
      if (answer.status !== 200) {
        // The server restarting or the link dropping is not an answer: keep asking for a while.
        if (++misses > 30) return { ok: false, reason: "timeout" };
        continue;
      }
      misses = 0;
      const step = answer.body.step;
      if (step === "done") return { ok: true };
      if (step === "rolled-back") return refused(`Installing the system service on ${nameOf(id)} didn't finish, so the device was put back as it was. Its terminals and files are untouched.`);
      if (step === "checking" || step === "elevated") stage?.("checking");
      else if (step === "installing") stage?.("installing");
      else if (step === "starting") stage?.("starting");
      else if (step === "handover") stage?.("handover");
    }
    return { ok: false, reason: "timeout" };
  };

  /** Why a password couldn't be sealed, in the person's words: what to fix when it is the input, the browser otherwise. */
  const sealRefusal = (id: string, error: unknown): string => {
    if (!(error instanceof SealError)) return "This browser can't seal the password for the device (it needs X25519). Nothing was sent.";
    switch (error.kind) {
      case "empty": return "Type the password first.";
      case "too-long": return "That password is longer than the device takes (1,024 bytes at most). Nothing was sent.";
      case "bad-key":
      case "bad-binding": return `The server's answer for ${nameOf(id)} didn't fit. Nothing was sent.`;
    }
  };

  /** What a try that was stopped resolves with: the pane that asked has closed, so nobody reads it (see `attempt`). */
  const stopped: Outcome = { ok: false, reason: "timeout" };

  /** A try whose password, if any, is already sealed: from here on no plaintext is held. */
  interface SealedTry { ready: Ready; sealed: string | undefined; assertion: Promise<unknown> }

  /**
   * Opens the attempt if it isn't open yet, then seals the password to the host's one-use key. This is the only frame that
   * holds the password after `attempt` returns, and it lets go of it (`secret = ""`) as soon as the sealed bytes exist or
   * sealing failed, so the plaintext never waits through the passkey prompt, `finish` or the minutes of `follow`. When
   * `signal` aborts while the attempt is being opened, the attempt is given back and no passkey prompt is shown.
   */
  const sealTry = async (id: string, secret: string, ready: Ready | undefined, assertion: Promise<unknown> | undefined, signal: AbortSignal | undefined): Promise<SealedTry | Outcome> => {
    if (!ready) {
      const opened = await (prepared.get(id)?.promise ?? begin(id));
      prepared.delete(id);
      if (!isReady(opened)) { secret = ""; return opened.refusal; }
      if (signal?.aborted) { secret = ""; await cancel(id, opened); return stopped; }
      ready = opened;
      assertion = passkey(ready);
    }
    const method = sealOf(ready.word);
    if (!method) { secret = ""; return { ready, sealed: undefined, assertion: assertion! }; }
    if (!secret) { await cancel(id, ready); return refused("Type the password first."); }
    let sealed: string;
    try {
      sealed = await sealPassword(ready.sealKey ?? "", { host: id, attempt: ready.attempt, method }, secret);
    } catch (error) {
      secret = "";
      // The passkey prompt may still be showing: let it end before saying why nothing was sent.
      await assertion!.catch(() => null);
      await cancel(id, ready);
      return refused(sealRefusal(id, error));
    }
    secret = "";
    return { ready, sealed, assertion: assertion! };
  };

  /**
   * The rest of a sealed try: the passkey's answer, `finish`, then following the upgrade. It never sees the password. A try
   * whose pane closed while the passkey prompt was up is given back instead of finished: nobody is left to see it run.
   */
  const completeTry = async (id: string, { ready, sealed, assertion }: SealedTry, stage: ((stage: Stage) => void) | undefined, signal: AbortSignal | undefined): Promise<Outcome> => {
    let proof: Record<string, unknown> | undefined;
    try {
      proof = proofOf(await assertion);
    } catch {
      proof = undefined;
    }
    if (!proof) {
      await cancel(id, ready);
      return refused("The passkey wasn't confirmed, so nothing was changed. Try again and confirm with your passkey.");
    }
    if (signal?.aborted) { await cancel(id, ready); return stopped; }
    stage?.("checking");
    const answer = await post("finish", { attempt: ready.attempt, ceremony: ready.approval.ceremony, proof, ...(sealed ? { sealed } : {}) });
    if (answer.status !== 200) return statusRefusal(id, answer.status);
    if (answer.body.outcome === "started") return follow(id, ready.attempt, stage, signal);
    return refusalFor(id, answer.body) ?? refused(`That didn't work, and nothing was changed on ${nameOf(id)}. Try again.`);
  };

  /** Gives back what `prepare` opened for `id`, now or once it has opened. */
  const release = (id: string): void => {
    const held = prepared.get(id);
    prepared.delete(id);
    if (!held) return;
    // Nobody waits for this answer here, but the next `begin` for the host does (`givingBack`).
    if (held.value) { if (isReady(held.value)) void cancel(id, held.value); }
    // Still opening: the next `begin` waits for it to open and be given back.
    else void holdBegin(id, held.promise.then((value) => isReady(value) ? cancel(id, value) : undefined));
  };

  return {
    selection: (id) => [id],
    sudoHosts: (id) => [id],
    isFull: (id) => entry(id)?.mode === "rootful",
    nameOf,
    canRaise: (id) => canRaise(entry(id), deps.canManage()),
    async probe(id): Promise<Probe> {
      const answer = await post("probe", { host: id });
      const base: Probe = { method: "sudo", denied: false, reachable: true };
      if (answer.status === 0 || answer.status === 503) return { ...base, reachable: false };
      if (answer.status !== 200) {
        const outcome = statusRefusal(id, answer.status);
        return { ...base, refusal: outcome.ok || outcome.reason !== "refused" ? `The server couldn't check ${nameOf(id)}.` : outcome.message };
      }
      const body = answer.body;
      if (body.outcome === "macos") return { ...base, refusal: typeof body.message === "string" ? body.message : `${nameOf(id)} is a Mac, where the infraternal agent doesn't need full access.` };
      if (body.full === true) return { ...base, refusal: `${nameOf(id)} already has full access.` };
      const word = wordOf(body.method);
      if (!word) return { ...base, refusal: `${nameOf(id)} has neither sudo, doas nor su that this account can use, so it can't get full access from here.` };
      const now = Date.now() / 1000;
      if (typeof body.retryAfter === "number" && body.retryAfter > now) return { ...base, method: methodOf(word), refusal: waitMessage(id, word, body.retryAfter) };
      return { method: methodOf(word), denied: body.denied === true, reachable: true, ...(word === "sudo-nopasswd" ? { passwordless: true } : {}) };
    },
    prepare,
    release,
    attempt(id, _method, secret, stage, signal) {
      // A pane that closed before its tap got here wants nothing: no passkey prompt, and the prepared attempt goes back.
      if (signal?.aborted) { release(id); return Promise.resolve(stopped); }
      // Start the passkey prompt now, inside the person's tap, when the attempt is ready; otherwise after it is.
      const held = prepared.get(id);
      let ready: Ready | undefined;
      let assertion: Promise<unknown> | undefined;
      if (held?.value && isReady(held.value) && Date.now() - held.value.at < PREPARED_FOR_MS) {
        ready = held.value;
        prepared.delete(id);
        assertion = passkey(ready);
      } else if (held?.value) {
        prepared.delete(id);
        if (isReady(held.value)) void cancel(id, held.value);
        else return Promise.resolve(held.value.refusal);
      }
      // `secret` goes straight into the sealing frame; the continuation below doesn't capture it.
      return sealTry(id, secret, ready, assertion, signal).then((result) => "ok" in result ? result : completeTry(id, result, stage, signal));
    },
    onChange: (listener) => deps.onHostsChange(listener),
  };
}
