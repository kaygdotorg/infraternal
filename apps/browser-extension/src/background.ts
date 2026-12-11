// SPDX-License-Identifier: AGPL-3.0-only
/** Admit only approved product tabs and stop all peer traffic on pause, revoke, or tab departure. */
import { extension, type Port } from "./browser";
import {
  ensureBridge, forgetCachedDeployment, forgetDeployment, readDeployment, readDeploymentStrict, type Deployment,
} from "./deployment";
import { CHOICE_NOTICE, CHOICE_QUERY, EXTENSION_CHANNEL, MAX_REVOKED_PROFILES, isMuxBuffer, isProfileId, readRequest, record, requestLane, type Request } from "./channel";
import { openExtensionPeer } from "./engine";
import { ExtensionPeer } from "./peer";
import { createProfile, readProfile, saveProfile, sign, type Profile } from "./profile";

/** Stop callbacks for open and still-admitting terminal ports. */
const terminals = new Map<() => void, string>();

/** Stop callbacks for every admitted port, with the server origin it was admitted for. */
const admitted = new Map<() => void, string>();

/**
 * The chosen server's origin as this worker last learned it, kept in step synchronously so every message can be checked
 * without a storage read. `known` turns true on the first read; from then on choice notices (`choiceNoticed`) and the
 * worker's own Disconnect are the only writers.
 */
const chosen: { known: boolean; origin?: string } = { known: false };

/** Whether ports admitted for `origin` may still act: false once the chosen server is known to be another, or none. */
const stillChosen = (origin: string): boolean => !chosen.known || chosen.origin === origin;

/**
 * The chosen server changed to `origin` (or to none). Stop every port admitted for another origin: terminals, ports
 * still naming their first action inside the opening deadline, and controls waiting behind a profile write. The
 * per-message and per-control checks in `admit` cover work already past this sweep.
 */
function choiceChanged(origin: string | undefined): void {
  chosen.known = true;
  chosen.origin = origin;
  for (const [stop, admittedFor] of [...admitted]) if (admittedFor !== origin) stop();
}

/** Serialize profile writes from multiple tabs so pause and sign-out cannot be lost. */
let profileChange: Promise<unknown> = Promise.resolve();

/** Pair a prepared profile with the installation that asked for it. */
interface EnrollmentReceipt {
  readonly id: string;
  readonly publicKey: string;
}

/** Keep cancellation and the prepared identity together until the write settles. */
interface Enrollment {
  readonly controller: AbortController;
  receipt?: EnrollmentReceipt;
  /** Opaque IDs revoked by scoped sign-outs while this generation awaits its ID. */
  revokedIds?: Set<string>;
  committing: boolean;
}

/** Keep the enrollment generation through its serialized storage commit. */
let enrollment: Enrollment | undefined;

/** How long one enrollment may take from the page's ticket to the server's answer. */
const REDEEM_MS = 10_000;

/** Bound admitted work across all product tabs. The isolated script validates before opening a port. */
const limits = { terminal: 32, control: 8, stop: 8 };
/** Count live ports by lane so stops retain their own capacity. */
const active = { terminal: 0, control: 0, stop: 0 };
/** Count only ports that have yet to name their first action. */
let opening = 0;
/**
 * Ports that passed the browser checks but wait for the chosen server to be read. They count toward the same cap as
 * `opening`: on a cold worker start every port waits on that first read, and without counting them a burst of
 * connects would all see an empty count and pass the cap.
 */
let waiting = 0;

/** Put every profile write behind the last one, even if the last write failed. */
function changeProfile<T>(change: () => Promise<T>): Promise<T> {
  const result = profileChange.then(change);
  profileChange = result.catch(() => {});
  return result;
}

/** Match the generation's key before or after its prepared ID reaches storage. */
function matchesEnrollmentReceipt(profile: Profile | undefined, receipt: EnrollmentReceipt): boolean {
  return profile !== undefined && profile.publicKey === receipt.publicKey &&
    (profile.id === undefined || profile.id === receipt.id);
}

/** Remember stops only while this enrollment waits for its server-assigned ID. */
function rememberScopedStops(pending: Enrollment, ids: readonly string[]): void {
  const revokedIds = pending.revokedIds ??= new Set<string>();
  for (const id of ids) {
    revokedIds.add(id);
    if (revokedIds.size > MAX_REVOKED_PROFILES) {
      // Fail closed if several sign-outs together exceed the memory bound.
      pending.controller.abort();
      return;
    }
  }
}

/**
 * The toolbar button and its shortcut. With a server chosen and allowed, open it. Otherwise open the setup page, which
 * asks for the address (suggesting the tab the person was on) and asks the browser for access on a real button press:
 * a permission prompt needs a user gesture, and a page button is the one gesture every Chromium-based browser and
 * Firefox pass through reliably.
 */
async function openProduct(from?: string): Promise<void> {
  const deployment = await ensureBridge();
  if (deployment) {
    await extension.tabs.create({ url: new URL("/?browser-extension", deployment.origin).href });
    return;
  }
  const chosen = await readDeployment();
  const suggestion = chosen?.origin ?? from;
  await extension.tabs.create({ url: extension.runtime.getURL("setup.html") + (suggestion ? `#${encodeURIComponent(suggestion)}` : "") });
}

/**
 * The product's Disconnect: give back the host access for `deployment`, unregister its page script and forget the
 * choice, so nothing of this server stays granted (#784, owner 2026-12-09: "unpairing removes the permission"). Only
 * while it is still the chosen server, so a late Disconnect from an old address cannot undo a newer choice.
 *
 * The worker stops treating it as chosen at once, before the first await of the forget: every port admitted for it
 * closes, and a tab of it that connects meanwhile is refused (Neon review of jext-perm2, P2-1). A newer server chosen
 * meanwhile keeps its choice (`forgetDeployment` keeps that one), and its setup page's notice names it.
 */
async function forgetIfChosen(deployment: Deployment): Promise<void> {
  if ((await readDeployment())?.origin !== deployment.origin || !stillChosen(deployment.origin)) return;
  choiceChanged(undefined);
  await forgetDeployment(deployment).catch(() => {});
}

/** Close peers synchronously before saving a new profile state. */
function stopTerminals(id?: string | readonly string[]): void {
  for (const [stop, profile] of terminals) {
    if (id === undefined || (typeof id === "string" ? id === profile : id.includes(profile))) stop();
  }
}

/**
 * Handle profile controls without handing the tab a reusable authentication credential. `origin` is the chosen server
 * the request came from; a new link key is made for it (#801).
 */
async function control(message: Request, origin: string, receipt?: EnrollmentReceipt): Promise<unknown> {
  let profile = await readProfile();
  switch (message.type) {
    case "status":
      return { id: profile?.id, paused: profile?.paused ?? true };
    case "identity":
      if (message.staleId && profile?.id) {
        if (profile.id !== message.staleId) throw new Error("Browser profile changed");
        stopTerminals(profile.id);
        await saveProfile();
        profile = undefined;
      }
      if (!profile) {
        profile = await createProfile(origin);
        await saveProfile(profile);
      }
      return { publicKey: profile.publicKey };
    case "pause":
    case "signed-out": {
      // An ID-less stop can arrive after this enrollment committed but before
      // the app received its ID. Match only the generation observed by the stop.
      const matchesStored = message.ids
        ? profile?.id !== undefined && message.ids.includes(profile.id)
        : message.id === profile?.id;
      const matches = matchesStored || (receipt && matchesEnrollmentReceipt(profile, receipt));
      if (message.type === "signed-out") {
        if (matches) await saveProfile();
        return {};
      }
      if (!matches) throw new Error("Browser profile changed");
      if (profile) await saveProfile({ ...profile, paused: true });
      return { paused: true };
    }
    case "disconnect":
      // The key goes when it is the one being disconnected; `admit` then gives back the server's access either way.
      if (profile && (profile.id === message.id || (receipt && matchesEnrollmentReceipt(profile, receipt)))) await saveProfile();
      return {};
    case "resume":
      if (!profile?.id || message.id !== profile.id) throw new Error("Browser profile changed");
      await saveProfile({ ...profile, paused: false });
      return { paused: false };
    default:
      throw new Error("Unknown browser profile action");
  }
}

/** The authority reply carries one small profile ID. Cancel larger or incomplete replies. */
async function readApproval(response: Response, signal: AbortSignal): Promise<string> {
  if (!response.ok || !response.body) throw new Error("Approval refused");
  const reader = response.body.getReader();
  const bytes = new Uint8Array(1024);
  let size = 0;
  try {
    for (;;) {
      signal.throwIfAborted();
      const { value, done } = await reader.read();
      if (done) break;
      if (size + value.length > bytes.length) throw new Error("Approval response is too large");
      bytes.set(value, size);
      size += value.length;
    }
    const result = record(JSON.parse(new TextDecoder().decode(bytes.subarray(0, size))));
    if (!isProfileId(result?.id)) throw new Error("Approval refused");
    return result.id;
  } finally {
    void reader.cancel().catch(() => {});
  }
}

/** Obtain a receipt without writing local authority before the initiating tab sees it. */
async function prepareEnrollment(deployment: Deployment, ticket: string, signal: AbortSignal): Promise<Profile & { id: string }> {
  const { origin } = deployment;
  await profileChange;
  const profile = await readProfile();
  if (!profile || profile.id || !(await extension.permissions.contains(deployment.grant))) throw new Error("Invalid approval");
  const body = JSON.stringify({ public_key: profile.publicKey });
  const proof = await sign(profile, origin, "redeem", ticket, body);
  signal.throwIfAborted();
  const response = await fetch(new URL("/v1/mesh/browser-extension/redeem", origin), {
    method: "POST", credentials: "omit", redirect: "error", cache: "no-store", signal,
    headers: { "content-type": "application/json", authorization: `Infraternal-Extension ${ticket}`, "x-infraternal-proof": proof },
    body,
  });
  signal.throwIfAborted();
  const id = await readApproval(response, signal);
  return { ...profile, id, paused: false };
}

/**
 * Check a new page port against the chosen server, then hand it to `admit`.
 *
 * The browser checks come first and are synchronous. The chosen server is read from memory after the first port, but
 * that read is still a promise, and the page's first message can arrive before it settles. So the port's listeners
 * are attached at once and whatever arrives early is replayed to `admit` in order. A port from any other origin, or
 * before setup, is disconnected without being read.
 *
 * Invariants: a waiting port holds one place under the cap (`waiting`) and gives it back exactly once, however it
 * ends. A port dropped here is marked gone before it is disconnected, because disconnecting from this side does not
 * fire this side's onDisconnect: without the mark, admission would still run later and replay what was buffered.
 */
function accept(port: Port): void {
  if (opening + waiting >= 16 || port.name !== EXTENSION_CHANNEL || port.sender?.frameId !== 0 ||
    !port.sender.tab || port.sender.tab.incognito || !port.sender.url) {
    port.disconnect();
    return;
  }
  // A notice the worker could not read yet is read first, so this port is judged against the choice as it is now.
  const caughtUp = noticeUnread ? choiceNoticed() : undefined;
  const sender = new URL(port.sender.url).origin;
  /** At most a request and its confirm can arrive before admission; more is a misbehaving page. */
  const early: unknown[] = [];
  let onMessage: ((message: unknown) => void) | undefined;
  let onDisconnect: (() => void) | undefined;
  let gone = false;
  waiting++;
  let released = false;
  /** Gives this port's waiting place back, once. */
  const release = (): void => { if (!released) { released = true; waiting--; } };
  /** Drops the port before admission: nothing buffered is ever replayed. */
  const drop = (): void => { gone = true; early.length = 0; release(); port.disconnect(); };
  port.onMessage.addListener((message) => {
    if (onMessage) onMessage(message);
    else if (gone) return;
    else if (early.length < 4) early.push(message);
    else drop();
  });
  port.onDisconnect.addListener(() => { gone = true; release(); onDisconnect?.(); });
  // Without a missed notice the read starts at once: several flows depend on ports being admitted in arrival order.
  void (caughtUp ? caughtUp.then(readDeployment) : readDeployment()).then((deployment) => {
    if (gone) return;
    // The first read seeds the synchronous copy; later reads may be an older cached answer, so they never overwrite it.
    if (!chosen.known) { chosen.known = true; chosen.origin = deployment?.origin; }
    if (!deployment || sender !== deployment.origin || !stillChosen(deployment.origin)) { drop(); return; }
    // `admit` takes over the count (`opening`) in the same turn, so the cap never sees a gap or a double count.
    release();
    admit({
      name: port.name,
      postMessage: (message) => port.postMessage(message),
      disconnect: () => port.disconnect(),
      onMessage: { addListener(listener) { onMessage = listener; for (const message of early.splice(0)) listener(message); } },
      onDisconnect: { addListener(listener) { onDisconnect = listener; } },
    }, deployment);
  }, drop);
}

/** Bind an admitted port to one terminal or one profile operation and refuse untrusted binary input. */
function admit(port: Port, deployment: Deployment): void {
  const approvedOrigin = deployment.origin;
  const approvedGrant = deployment.grant;

  let current: ExtensionPeer | undefined;
  let confirm: ((id: string) => void) | undefined;
  let cancel: (() => void) | undefined;
  let lane: ReturnType<typeof requestLane> | undefined;
  let holdLane = false;
  opening++;
  /** No browser connection may occupy an unclassified port indefinitely. */
  const openingDeadline = setTimeout(() => stop(), 1000);
  let closed = false;
  let disconnected = false;
  /** Let native port disconnects and explicit Pause share the same close path. */
  const stop = () => {
    if (closed) return;
    closed = true;
    clearTimeout(openingDeadline);
    if (!lane) opening--;
    else if (!holdLane) active[lane]--;
    cancel?.();
    terminals.delete(stop);
    admitted.delete(stop);
    if (current) current.stop();
    else if (!disconnected) port.disconnect();
  };
  admitted.set(stop, approvedOrigin);
  port.onDisconnect.addListener(() => {
    disconnected = true;
    stop();
  });
  port.onMessage.addListener((raw) => {
    if (closed) return;
    // Checked on every message: the chosen server may have changed since this port was admitted.
    if (!stillChosen(approvedOrigin)) { stop(); return; }
    const message = record(raw);
    if (!message) return;
    if (lane) {
      if (message.type === "bytes" && isMuxBuffer(message.bytes)) current?.send(message.bytes);
      if (message.type === "confirm" && isProfileId(message.id)) confirm?.(message.id);
      return;
    }
    const request = readRequest(message);
    if (!request) { stop(); return; }
    const nextLane = requestLane(request);
    if (active[nextLane] >= limits[nextLane]) { stop(); return; }
    clearTimeout(openingDeadline);
    opening--;
    lane = nextLane;
    active[lane]++;
    if (request.type === "open") {
      const { id, ticket, host, session } = request;
      terminals.set(stop, id);
      current = new ExtensionPeer(async (signal) => {
        await profileChange;
        const profile = await readProfile();
        signal.throwIfAborted();
        if (profile?.id !== id || profile.paused || !(await extension.permissions.contains(approvedGrant))) {
          throw new Error("Browser profile is paused or disconnected");
        }
        signal.throwIfAborted();
        // The proof binds this server, the action, the tab's one-use ticket and the exact body (#784 U7a).
        return openExtensionPeer(approvedOrigin, { ticket, host, ...(session ? { session } : {}) },
          (action, body) => sign(profile, approvedOrigin, action, ticket, body), signal);
      }, (event) => {
        if (event.type === "closed") {
          if (!closed && lane) active[lane]--;
          closed = true;
          terminals.delete(stop);
          admitted.delete(stop);
        }
        if (disconnected) return;
        try { port.postMessage(event); }
        catch { stop(); }
        if (event.type === "closed") port.disconnect();
      });
      void current.open();
      return;
    }

    if (request.type === "redeem") {
      if (enrollment) { stop(); return; }
      const operation: Enrollment = { controller: new AbortController(), committing: false };
      enrollment = operation;
      const signal = operation.controller.signal;
      // Signing (ML-DSA in WebAssembly) plus one server round trip. 1.3 s was measured on a loaded build host, so a
      // 2 s bound failed real links there; 10 s still ends well inside the ticket's 60 s life on the server.
      const deadline = setTimeout(stop, REDEEM_MS);
      cancel = () => {
        clearTimeout(deadline);
        operation.controller.abort();
        if (!operation.committing && enrollment === operation) enrollment = undefined;
      };
      signal.addEventListener("abort", stop, { once: true });
      void prepareEnrollment(deployment, request.ticket, signal).then((profile) => {
        signal.throwIfAborted();
        const receipt = { id: profile.id, publicKey: profile.publicKey };
        operation.receipt = receipt;
        const revoked = operation.revokedIds?.has(receipt.id);
        operation.revokedIds = undefined;
        if (revoked) {
          // Queue removal before releasing this generation. A new enrollment must wait for it.
          void changeProfile(async () => {
            if (matchesEnrollmentReceipt(await readProfile(), receipt)) await saveProfile();
          }).then(stop, stop);
          return;
        }
        confirm = (id) => {
          if (id !== profile.id) { stop(); return; }
          confirm = undefined;
          operation.committing = true;
          void changeProfile(async () => {
            signal.throwIfAborted();
            const active = await readProfile();
            if (!active || active.publicKey !== profile.publicKey || active.id) throw new Error("Browser profile changed");
            await saveProfile(profile, signal);
            return { id, paused: false };
          }).then(
            (result) => { if (!closed) port.postMessage({ type: "result", result }); },
            () => { if (!closed) port.postMessage({ type: "refused" }); },
          ).catch(() => {}).finally(() => {
            if (enrollment === operation) enrollment = undefined;
            stop();
          });
        };
        port.postMessage({ type: "prepared", id: profile.id });
      }).catch(stop);
      return;
    }

    let stoppedReceipt: EnrollmentReceipt | undefined;
    if (request.type === "pause" || request.type === "signed-out" || request.type === "disconnect") {
      const pending = enrollment;
      const pendingId = pending?.receipt?.id;
      const target = request.ids ?? request.id;
      const matchesPending = target === undefined || (pendingId !== undefined &&
        (typeof target === "string" ? target === pendingId : target.includes(pendingId)));
      if (pending && matchesPending) {
        // A product tab can stop its own enrollment by the prepared ID before commit.
        stoppedReceipt = pending.receipt;
        pending.controller.abort();
      } else if (pending && pendingId === undefined && request.ids) {
        // The server scopes these opaque IDs to the signing-out account and session.
        rememberScopedStops(pending, request.ids);
      }
      const id = target ?? stoppedReceipt?.id;
      if (id !== undefined) stopTerminals(id);
    }
    holdLane = true;
    // A control can wait behind earlier profile writes. A server change among them ends its authority, even though an
    // ordinary close of its tab does not (a sign-out from a closing tab must still apply).
    const change = changeProfile(() => {
      if (!stillChosen(approvedOrigin)) throw new Error("Browser profile changed");
      return control(request, approvedOrigin, stoppedReceipt);
    });
    void change.then(
      (result) => {
        if (!closed) port.postMessage({ type: "result", result });
        // After the reply, so the page hears it before its bridge loses access.
        if (request.type === "disconnect") void forgetIfChosen(deployment);
      },
      () => { if (!closed) port.postMessage({ type: "refused" }); },
    ).catch(() => {}).finally(() => {
      active[nextLane]--;
      stop();
    });
  });
}

/**
 * Answers a content script's `CHOICE_QUERY`: the chosen server's origin, told only to a top-level page of exactly that
 * server (#830). It rides the same `runtime.connect` ports as the page bridge, under its own name, because a query
 * must not wait for or count against bridge admission (which itself needs the answer). Any other page gets `{}`, so no page learns which server is chosen unless it is that server. The
 * answer comes from the extension's own database (`readDeployment`), which nothing a page writes can change.
 */
function answerChoice(port: Port): void {
  // Only this extension's own content script in a top-level, non-private tab. `onConnect` never sees ports from other
  // extensions or pages (they arrive on a separate event, which the worker never accepts); the id check says so explicitly.
  const from = port.sender;
  const url = from?.id === extension.runtime.id && from.frameId === 0 && from.tab && !from.tab.incognito ? from.url : undefined;
  let sender: string | undefined;
  try { sender = url ? new URL(url).origin : undefined; } catch { sender = undefined; }
  // A sender that can never be told is refused in this turn, with no database read on its behalf.
  if (sender === undefined) { replyOnce(port, {}); return; }
  // A notice the worker missed while the store was down is read before answering: otherwise the newly chosen server's
  // page, which asks before it opens any bridge port, would be told {} and never attach (Neon r2 P2-1).
  const caughtUp = noticeUnread ? choiceNoticed() : undefined;
  void (caughtUp ? caughtUp.then(readDeployment) : readDeployment()).then((deployment) => {
    const yes = deployment !== undefined && sender === deployment.origin && stillChosen(deployment.origin);
    replyOnce(port, yes ? { origin: deployment.origin } : {});
  });
}

/**
 * Sends `answer` and closes the port. The page may already have gone (its tab closed or navigated), and then the browser
 * throws on either call; there is nobody left to answer, so that is ignored.
 */
function replyOnce(port: Port, answer: Record<string, string>): void {
  try { port.postMessage(answer); } catch { /* the page is gone */ }
  try { port.disconnect(); } catch { /* already closed */ }
}

/**
 * A choice notice arrived while the extension's database would not open, so the worker has not seen the new choice.
 * The next page port (`accept`) or choice query (`answerChoice`) reads it again, and waits for that read, before it is
 * judged against a choice the worker may have wrong.
 */
let noticeUnread = false;

/** Whether a port comes from one of this extension's own pages (the setup page), never from a content script. */
function fromExtensionPage(port: Port): boolean {
  const own = extension.runtime.getURL("");
  return port.sender?.id === extension.runtime.id && typeof port.sender.url === "string" && port.sender.url.startsWith(own);
}

/**
 * The setup page saved, changed or forgot the chosen server (`CHOICE_NOTICE`, #830). The notice carries nothing: the
 * worker reads the choice again from the extension's database. A link key made for one server is never offered to
 * another, so on a real change it goes, every port of the old server closes, and the bridge follows the new choice.
 * The same server read again is not a change: the link stays.
 *
 * This replaced a `storage.local` change listener: content scripts can write `storage.local`, so a page that took over
 * its content script could unlink the profile, stop terminals and move the admitted origin (#830 audit). Only an
 * extension page can send this notice.
 *
 * Resolves, never rejects, once the read is applied (or marked unread again), so a port or query waiting on it is
 * judged against the choice as it is now.
 */
function choiceNoticed(): Promise<void> {
  // Cleared before the read, and set again only if this read fails too, so two ports arriving together do not both
  // take the retry and a failure is never lost.
  noticeUnread = false;
  forgetCachedDeployment();
  return readDeploymentStrict().then((deployment) => {
    const next = deployment?.origin;
    if (chosen.known && chosen.origin === next) return;
    enrollment?.controller.abort();
    stopTerminals();
    choiceChanged(next);
    void changeProfile(() => saveProfile()).catch(() => {});
    void ensureBridge().catch(() => {});
  }, () => {
    // The database did not open, so the new choice is unknown. That is not "no server" (Appendix C): the link key stays,
    // because the failure may pass, and nothing is installed. Everything stops, and the notice is read again when the
    // next page port or choice query arrives (`noticeUnread`); until then a page's own read fails closed too.
    noticeUnread = true;
    enrollment?.controller.abort();
    stopTerminals();
    for (const stop of [...admitted.keys()]) stop();
  });
}

extension.runtime.onConnect.addListener((port) => {
  if (port.name === CHOICE_QUERY) { answerChoice(port); return; }
  if (port.name === CHOICE_NOTICE) {
    port.disconnect();
    if (fromExtensionPage(port)) void choiceNoticed();
    return;
  }
  accept(port);
});
/** A toolbar click may come from any tab: an HTTPS address there is only a suggestion for the setup page. */
const suggestFrom = (url?: string): string | undefined => {
  try { return url && new URL(url).protocol === "https:" ? new URL(url).origin : undefined; } catch { return undefined; }
};
extension.action.onClicked.addListener((tab) => { void openProduct(suggestFrom(tab?.url)).catch(() => {}); });
extension.commands.onCommand.addListener((command) => {
  if (command === "open-product") void openProduct().catch(() => {});
});
// Access granted from the browser's site-access menu instead of the setup page still installs the bridge.
extension.permissions.onAdded.addListener(() => { void ensureBridge().catch(() => {}); });
// After an install, an update or a reload of the unpacked folder, put the bridge back into tabs already open.
extension.runtime.onInstalled.addListener(() => { void ensureBridge().catch(() => {}); });
extension.runtime.onStartup.addListener(() => { void ensureBridge().catch(() => {}); });
extension.permissions.onRemoved.addListener(() => {
  // Any removal may be the chosen server's: stop first, then let ensureBridge find out what is still allowed.
  void readDeployment().then(async (deployment) => {
    if (deployment && await extension.permissions.contains(deployment.grant)) return;
    enrollment?.controller.abort();
    stopTerminals();
  });
});
