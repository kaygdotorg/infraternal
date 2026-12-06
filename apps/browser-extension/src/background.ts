// SPDX-License-Identifier: AGPL-3.0-only
/** Admit only approved product tabs and stop all peer traffic on pause, revoke, or tab departure. */
import { extension, hostGrant, origin, type Port } from "./browser";
import { EXTENSION_CHANNEL, MAX_REVOKED_PROFILES, isMuxBuffer, isProfileId, readRequest, record, requestLane, type Request } from "./channel";
import { openExtensionPeer } from "./engine";
import { ExtensionPeer } from "./peer";
import { createProfile, readProfile, saveProfile, sign, type Profile } from "./profile";

/** Stop callbacks for open and still-admitting terminal ports. */
const terminals = new Map<() => void, string>();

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

/** Bound admitted work across all product tabs. The isolated script validates before opening a port. */
const limits = { terminal: 32, control: 8, stop: 8 };
/** Count live ports by lane so stops retain their own capacity. */
const active = { terminal: 0, control: 0, stop: 0 };
/** Count only ports that have yet to name their first action. */
let opening = 0;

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

/** Invoke only from the toolbar gesture so the browser can grant the optional host access. */
async function openProduct(request: boolean): Promise<void> {
  if (!origin || !hostGrant) return;
  const allowed = request
    ? await extension.permissions.request(hostGrant)
    : await extension.permissions.contains(hostGrant);
  if (!allowed) return;
  const scripts = await extension.scripting.getRegisteredContentScripts({ ids: [EXTENSION_CHANNEL] });
  if (!scripts.length) {
    try {
      await extension.scripting.registerContentScripts([{
        id: EXTENSION_CHANNEL, matches: hostGrant.origins, js: ["content.js"], runAt: "document_start",
      }]);
    } catch (error) {
      if (!(await extension.scripting.getRegisteredContentScripts({ ids: [EXTENSION_CHANNEL] })).length) throw error;
    }
  }
  await extension.tabs.create({ url: new URL("/?browser-extension", origin).href });
}

/** Close peers synchronously before saving a new profile state. */
function stopTerminals(id?: string | readonly string[]): void {
  for (const [stop, profile] of terminals) {
    if (id === undefined || (typeof id === "string" ? id === profile : id.includes(profile))) stop();
  }
}

/** Handle profile controls without handing the tab a reusable authentication credential. */
async function control(message: Request, receipt?: EnrollmentReceipt): Promise<unknown> {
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
        profile = await createProfile();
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
async function prepareEnrollment(ticket: string, signal: AbortSignal): Promise<Profile & { id: string }> {
  if (!origin || !hostGrant) throw new Error("Deployment access unavailable");
  await profileChange;
  const profile = await readProfile();
  if (!profile || profile.id || !(await extension.permissions.contains(hostGrant))) throw new Error("Invalid approval");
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

/** Bind a port to one terminal or one profile operation and refuse untrusted binary input. */
function accept(port: Port): void {
  if (!origin || !hostGrant || opening >= 16 || port.name !== EXTENSION_CHANNEL || port.sender?.frameId !== 0 ||
    !port.sender.tab || port.sender.tab.incognito || !port.sender.url ||
    new URL(port.sender.url).origin !== origin) {
    port.disconnect();
    return;
  }
  const approvedOrigin = origin;
  const approvedGrant = hostGrant;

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
    if (current) current.stop();
    else if (!disconnected) port.disconnect();
  };
  port.onDisconnect.addListener(() => {
    disconnected = true;
    stop();
  });
  port.onMessage.addListener((raw) => {
    if (closed) return;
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
      const { id, ticket } = request;
      terminals.set(stop, id);
      current = new ExtensionPeer(async (signal) => {
        await profileChange;
        const profile = await readProfile();
        signal.throwIfAborted();
        if (profile?.id !== id || profile.paused || !(await extension.permissions.contains(approvedGrant))) {
          throw new Error("Browser profile is paused or disconnected");
        }
        signal.throwIfAborted();
        return openExtensionPeer(approvedOrigin, ticket, (body) => sign(profile, approvedOrigin, "lease", ticket, body), signal);
      }, (event) => {
        if (event.type === "closed") {
          if (!closed && lane) active[lane]--;
          closed = true;
          terminals.delete(stop);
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
      const deadline = setTimeout(stop, 2000);
      cancel = () => {
        clearTimeout(deadline);
        operation.controller.abort();
        if (!operation.committing && enrollment === operation) enrollment = undefined;
      };
      signal.addEventListener("abort", stop, { once: true });
      void prepareEnrollment(request.ticket, signal).then((profile) => {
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
    if (request.type === "pause" || request.type === "signed-out") {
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
    const change = changeProfile(() => control(request, stoppedReceipt));
    void change.then(
      (result) => { if (!closed) port.postMessage({ type: "result", result }); },
      () => { if (!closed) port.postMessage({ type: "refused" }); },
    ).catch(() => {}).finally(() => {
      active[nextLane]--;
      stop();
    });
  });
}

extension.runtime.onConnect.addListener(accept);
extension.action.onClicked.addListener(() => { void openProduct(true).catch(() => {}); });
extension.commands.onCommand.addListener((command) => {
  if (command === "open-product") void openProduct(false).catch(() => {});
});
extension.permissions.onRemoved.addListener(({ origins }) => {
  if (hostGrant && origins?.includes(hostGrant.origins[0]!)) {
    enrollment?.controller.abort();
    stopTerminals();
  }
});
