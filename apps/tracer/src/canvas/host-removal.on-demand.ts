/**
 * Registry-labelled host removal for both machine details and the palette [D16, D168]. The server
 * dry-runs it and requires a passkey bound to the exact removal (D427).
 * Pending cleanup keeps both the host row and the manual uninstall copy action available.
 * Forget stops pending cleanup for a revoked host within the same admin window (D369, #591).
 * Different hosts are removed in parallel (the server admits eight at once); the same host is never worked on twice, and
 * each managed removal spends its own exact approval (D427).
 */
import { ICON_INFO } from "../../../../packages/ui/src/icons";
import { mountConfirmTip } from "../../../../packages/ui/src/tooltip";
import { ActionApprovalCancelled, finishActionApproval, readHostApprovalReceipt, recoveryAuth as auth, refuseActionApproval, reviewActionApproval, startActionApproval, type AuthStart } from "../auth";
import { confirmHostForget, confirmHostRemoval, REMOVE_DEVICE_LABEL } from "./host-removal-confirm";
import type { CoreScreen } from "../core-screen";
import type { RemovalOutcome } from "./context";
import { isCanonicalUuid } from "../identifiers";
interface RemovalStart { review: string; action: { host_id: string; host: string; uninstall: boolean } }
/**
 * `manual` carries the command that removes a leftover install. While `host_cleanup` is `pending` the
 * server asks the host when it next connects and this is only the fallback (#409); otherwise the host
 * could not uninstall itself. Device-approved `up_install` responses carry their own next steps.
 */
interface Result { state: string; host_id: string; host_cleanup: string; message: string; manual?: string | null; up_install?: boolean }
/** The server's plain reason when someone tries to remove the infraternal agent on your server (#901). */
export const SERVER_AGENT_REMOVAL = "This is the infraternal agent on your server, so it can't be removed.";
/** Retain the response status so only an expired admin window triggers a passkey request. */
class RemovalError extends Error {
  /** A safe user-facing reason and the protocol status, never the response body. */
  constructor(message: string, readonly status: number) { super(message); }
}
/** Send a bounded host-management step with the browser session and same-origin checks. */
async function post<T>(path: string, body: unknown, failure = "Couldn't remove this device. Check your connection and try again."): Promise<T> {
  const response = await fetch(`/remote/hosts/${path}`, { method: "POST", credentials: "same-origin", cache: "no-store", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  if (response.status === 428 && path === "remove/finish") {
    const challenge = await response.json() as HostRemovalChallenge;
    if (challenge.type === "challenge" && challenge.action_id === "remote.host.remove"
      && challenge.challenge?.kind === "passkey" && challenge.challenge.purpose === "approve_action"
      && /^[A-Za-z0-9_-]{43}$/.test(challenge.request_id)) return challenge as T;
  }
  if (!response.ok) {
    const serverAgent = response.status === 409
      && await response.json().then((body: unknown) => typeof body === "object" && body !== null && (body as { code?: unknown }).code === "server_agent", () => false);
    throw new RemovalError(serverAgent ? SERVER_AGENT_REMOVAL
      : response.status === 401 ? "Your session has ended. Sign in again, then try again."
      : response.status === 403 ? "Your account doesn't have permission for this device. Refresh the device list and try again."
      : response.status === 429 ? "Too many device removals are running at once. Wait a moment, then try again."
      : response.status >= 500 ? "Server error while updating this device. Wait a moment and try again." : failure, response.status);
  }
  return await response.json() as T;
}

/**
 * How many times the admin window has been renewed in this page. A removal that met a closed window compares it with the
 * value it saw before asking, so one that was refused just before a renewal landed retries at once and never prompts again.
 */
let renewals = 0;
/** The passkey renewal in progress, shared so that removals running in parallel open one prompt, not one each (#519). */
let renewing: Promise<void> | undefined;
/** Hosts whose removal waits on the renewal in progress, by id, in the order they asked; the prompt's title names them. */
const waiting = new Map<string, string>();
/** Redraws the open prompt's title when another host joins it. */
let retitle: (() => void) | undefined;
/**
 * The question the shared prompt asks, for everyone it unblocks: the host's name when one waits, both names when two
 * short ones wait, otherwise how many (a long list of names would not fit a compact card).
 */
export function renewalTitle(names: readonly string[]): string {
  const named = names.join(" and ");
  return names.length === 1 || (names.length === 2 && named.length <= 40) ? `Confirm removal of ${named}` : `Confirm removal of ${names.length} devices`;
}
/** Renew the admin window once for everyone who needs it now; the prompt is titled for every host that has joined it. */
function renewOnce(id: string, name: string): Promise<void> {
  waiting.set(id, name);
  retitle?.();
  return renewing ??= renewWindow(id).then(() => { renewals += 1; }).finally(() => { renewing = undefined; waiting.clear(); retitle = undefined; });
}

/** Prepare first, then invoke WebAuthn directly from a fresh tap so mobile browsers keep user activation. */
async function renewWindow(id: string): Promise<void> {
  const start = await post<AuthStart>("reauth/start", { host_id: id });
  const publicKey = auth.requestOptions(start.options.publicKey);
  await new Promise<void>((resolve, reject) => {
    const title = document.createElement("span");
    const draw = (): void => { title.textContent = renewalTitle([...waiting.values()]); };
    draw();
    retitle = draw;
    mountConfirmTip(null, {
      titleNode: title,
      effect: "This renews your browser admin window.",
      named: true, confirmLabel: "Confirm with passkey", cancelLabel: "Keep device",
      onCancel: () => reject(new Error("Passkey confirmation was cancelled. The device was not removed.")),
      onConfirm: () => {
        // No await before this call: the click itself starts the platform passkey prompt.
        void navigator.credentials.get({ publicKey }).then(async assertion => {
          if (!(assertion instanceof PublicKeyCredential)) throw new Error("Passkey confirmation was cancelled. The device was not removed.");
          await post("reauth/finish", { host_id: id, ceremony: start.ceremony, proof: auth.credentialProof(assertion) }, "Couldn't verify your passkey. Try again.");
          resolve();
        }).catch((error: unknown) => reject(error instanceof DOMException
          ? new Error(error.name === "NotAllowedError" ? "Passkey confirmation was cancelled or timed out. The device was not removed." : "This browser could not confirm your passkey. Try again.") : error));
      },
    });
  });
}

/** The route's one typed challenge for a confirmed host removal. */
interface HostRemovalChallenge {
  type: "challenge";
  action_id: "remote.host.remove";
  request_id: string;
  challenge: { kind: "passkey"; purpose: "approve_action" };
}

/** Pause browser receipt waits while the page is hidden; wake once on visibilitychange. */
function waitUntilVisible(): Promise<void> {
  if (typeof document === "undefined" || document.visibilityState !== "hidden") return Promise.resolve();
  return new Promise<void>((resolve) => {
    const onVisible = (): void => {
      if (document.visibilityState === "hidden") return;
      document.removeEventListener("visibilitychange", onVisible);
      resolve();
    };
    document.addEventListener("visibilitychange", onVisible);
  });
}

/** Re-request the server's 15 s long-poll while pending and visible; stop on any terminal state. */
async function waitForHostApprovalReceipt(requestId: string): Promise<Awaited<ReturnType<typeof readHostApprovalReceipt>> | undefined> {
  for (;;) {
    await waitUntilVisible();
    const receipt = await readHostApprovalReceipt(requestId).catch(() => undefined);
    if (!receipt || receipt.state !== "pending") return receipt;
  }
}

/** Spend the shared approval using the existing browser passkey confirmation. */
async function removeReviewed(id: string): Promise<Result> {
  const review = await post<RemovalStart>("remove/start", { host_id: id, uninstall: true });
  if (review.action.host_id !== id || review.action.uninstall !== true || typeof review.review !== "string") {
    throw new Error("Device confirmation changed. Try again.");
  }
  const event = await post<HostRemovalChallenge>("remove/finish", { host_id: id, review: review.review });
  if (event.type !== "challenge") throw new Error("Couldn't start device approval. Try again.");
  const approval = await reviewActionApproval(event.request_id);
  const { kind, host_id, uninstall, host, effect } = approval.action;
  if (kind !== "remote.host.remove" || host_id !== id || uninstall !== true
    || !host || !effect) throw new Error("Device confirmation changed. Try again.");
  const ceremony = await startActionApproval(event.request_id);
  return new Promise<Result>((resolve, reject) => {
    const refuse = (): void => {
      void refuseActionApproval(event.request_id).then(
        () => reject(new Error("Device removal was refused.")), reject,
      );
    };
    mountConfirmTip(null, {
      titleNode: Object.assign(document.createElement("span"), { textContent: `Remove ${host}?` }),
      effect,
      named: true, confirmLabel: "Confirm with passkey", cancelLabel: "Keep device",
      onCancel: refuse,
      onReplace: refuse,
      onConfirm: () => {
        void finishActionApproval<Result>(event.request_id, ceremony).catch(async (error: unknown) => {
          if (error instanceof ActionApprovalCancelled) throw error;
          const receipt = await waitForHostApprovalReceipt(event.request_id);
          if (receipt?.state !== "done" || receipt.action !== "remote.host.remove"
            || receipt.target !== id || !Number.isSafeInteger(receipt.audit_id)) throw error;
          // The durable receipt confirms revocation. Cleanup can still change as the host reconnects.
          return { state: "pending", host_id: id, host_cleanup: "unknown", message: "Access revoked. Refresh the device list to check cleanup." };
        }).then(resolve, reject);
      },
    });
  });
}
/** Forget one host, renewing the admin window once if it has closed (#563), like a removal does. */
async function forgetReviewed(id: string, name: string): Promise<{ host_id: string; state: string; message: string }> {
  const seen = renewals;
  const run = (): Promise<{ host_id: string; state: string; message: string }> =>
    post("forget", { host_id: id }, "Couldn't forget this device. Refresh the device list or sign in again, then try again.");
  try { return await run(); }
  catch (error) {
    if (!(error instanceof RemovalError) || error.status !== 428) throw error;
    // A renewal that finished while this request was in flight already reopened the window.
    if (renewals === seen) await renewOnce(id, name);
    return run();
  }
}
/** Confirm a host removal and keep pending cleanup visible until server delivery. */
export async function createHostRemoval(core: CoreScreen, removed: (id: string) => void) {
  // The server's `label` is a sentence describing the action; rows and buttons use this short name instead.
  let label: string | undefined;
  try { const action = await post<{ id: string; label: string }>("actions", {}); if (action.id === "remote.host.remove" && typeof action.label === "string") label = REMOVE_DEVICE_LABEL; } catch { /* The optional remote component or owner authority is unavailable. */ }
  /** Hosts with a removal or forget under way. Per host, so two different hosts never wait for each other (#519). */
  const running = new Set<string>();
  /**
   * Errors already said aloud. Removals that waited on one shared passkey renewal all fail with that one error; it gets a
   * single toast, not one per waiting host, while each host still reports its own failed outcome.
   */
  const toasted = new WeakSet<Error>();
  return {
    label: () => label,
    /** Forget a revoked host after the owner confirms the remaining cleanup is theirs. */
    forget(id: string, name: string, anchor: HTMLElement | null, returnFocus?: () => void): void {
      if (!label || !isCanonicalUuid(id)) return;
      /** Said aloud like a removal's refusals (#486): a silent no-op looks like a broken button. */
      const again = (): boolean => { if (!running.has(id)) return false; core.toast.show({ message: `${name} is already being removed or forgotten.`, tone: "error", duration: 6000 }); return true; };
      if (again()) return;
      confirmHostForget(name, anchor, () => {
        if (again()) return;
        running.add(id);
        void forgetReviewed(id, name).then((result) => {
          if (result.host_id !== id || result.state !== "forgotten") throw new Error("Couldn't confirm that this device was forgotten. Refresh the device list to check its state.");
          removed(id);
          core.toast.show({ message: result.message, duration: 5000 });
        }).catch((error: unknown) => core.toast.show({ message: error instanceof Error ? error.message : "Couldn't forget this device. Check your connection and try again.", tone: "error", duration: 6000 })).finally(() => { running.delete(id); });
      }, returnFocus);
    },
    /**
     * Review and persist denial; pending acceptance leaves the host in inventory.
     *
     * It never returns silently (#486): when it cannot start (the account cannot manage hosts, the id is not a host's, or a
     * removal is already running) it says so, by a toast for the card and the sidebar, and in the outcome for the panel's
     * own question. `confirmed` means the panel already asked, so the work starts at once and the outcome is returned for
     * the panel to show inline (pending, removed, failed); otherwise the confirmation card asks first and resolves
     * `undefined`, the card and toasts being its whole answer.
     */
    remove(id: string, name: string, anchor: HTMLElement | null, returnFocus?: () => void, confirmed = false): Promise<RemovalOutcome | undefined> {
      const refusal = !label ? "Removing devices is not available to this account." : !isCanonicalUuid(id) ? `${name} can't be removed from here.` : running.has(id) ? `${name} is already being removed.` : undefined;
      if (refusal !== undefined) {
        if (!confirmed) core.toast.show({ message: refusal, tone: "error", duration: 6000 });
        return Promise.resolve({ state: "refused", message: refusal });
      }
      const go = async (): Promise<RemovalOutcome> => {
        running.add(id);
        try {
          const result = await removeReviewed(id);
          if (!["removed", "pending"].includes(result.state) || result.host_id !== id) throw new Error("Couldn't confirm device removal. Refresh the device list to check its state.");
          if (result.state === "removed") removed(id);
          const manual = result.manual;
          // Pending delivery must keep the same local uninstall action as a completed removal with a leftover installation
          // (#235). A `pending` cleanup is not a failure: the server asks the host to uninstall itself when it next connects,
          // and the command is only the fallback for a machine that never comes back (#409).
          const asking = result.state === "pending" && result.host_cleanup === "pending";
          const refused = result.host_cleanup === "refused";
          if (typeof manual === "string" && manual) {
            core.toast.show({
              message: refused || result.up_install ? result.message : asking
                ? `${name}: access revoked. It uninstalls infraternal as soon as it connects. If it never comes back, copy the command and run it there.`
                : result.state === "pending"
                  ? `${name}: revoked, cleanup pending. infraternal is still installed on it. Copy the command and run it there.`
                  : `${name} was removed here, but infraternal is still installed on it. Copy the command and run it there.`,
              // Waiting, not done: the shared info mark, never the success tick a toast shows by default (#409).
              ...(asking ? { icon: ICON_INFO } : { tone: "error" as const }),
              dismissible: true,
              action: { label: "Copy command", onSelect: () => { void navigator.clipboard.writeText(manual).then(() => core.toast.show({ message: `Command copied. Run it on ${name}.`, duration: 5000 }), () => core.toast.show({ message: result.message, tone: "error", dismissible: true })); } },
            });
          } else {
            core.toast.show({ message: result.message, duration: 5000, ...(refused ? { tone: "error" as const } : result.state === "pending" ? { icon: ICON_INFO } : {}) });
          }
          return { state: result.state === "removed" ? "removed" : "pending", message: refused || result.up_install || result.host_cleanup === "unknown" ? result.message : asking ? `${name}: access revoked. It uninstalls infraternal as soon as it connects.` : result.state === "pending" ? `${name}: access revoked. The uninstall is still pending.` : `${name} was removed.` };
        } catch (error) {
          const message = error instanceof Error ? error.message : "Device removal failed. Try again.";
          if (!(error instanceof Error) || !toasted.has(error)) core.toast.show({ message, tone: "error", duration: 6000 });
          if (error instanceof Error) toasted.add(error);
          return { state: "failed", message };
        } finally {
          running.delete(id);
        }
      };
      if (confirmed) return go();
      confirmHostRemoval(name, anchor, () => { void go(); }, returnFocus);
      return Promise.resolve(undefined);
    },
  };
}
