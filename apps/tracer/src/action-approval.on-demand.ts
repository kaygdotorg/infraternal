// SPDX-License-Identifier: AGPL-3.0-only
/** Shows the signed-in approval facts and owns one live, request-bound passkey action. */
import { createImpactReview, type ImpactAction, type ImpactReview } from "../../../packages/ui/src/impact-review";
import { createKeyValueList, type KeyValueRow } from "../../../packages/ui/src/kv-list";
import { AuthError, credentialProof, post, requestOptions, type AuthStart } from "./auth";
import { el } from "./canvas/dom";

/** A scoped review read through the signed-in browser session. Request bindings stay in memory. */
export interface ActionApprovalReview {
  user_id: string;
  requester: string;
  device: string;
  reported_surface: string;
  observed_source: string | null;
  user_code: string;
  expires: number;
  action: {
    kind: "invite" | "role" | "cancel" | "remove" | "ssh.root.install" | "remote.host.remove" | "mesh.node.delete";
    username?: string;
    role?: "admin" | "member";
    host?: string;
    target?: string | { kind: "manual"; value: string };
    effect?: string;
  };
}

/** Reads the pending action. Opening or cancelling the review has no effect on the action. */
export const reviewActionApproval = (token: string, signal: AbortSignal): Promise<ActionApprovalReview> =>
  post("action-approval-review", { token }, {}, signal);

/** Prepares the bound challenge before the click that starts WebAuthn. */
export const startActionApproval = (token: string, signal: AbortSignal): Promise<AuthStart> =>
  post("action-approve-start", { token }, {}, signal);

/** Starts WebAuthn on the approval click and submits proof only for this request. */
export async function finishActionApproval(token: string, start: AuthStart, signal: AbortSignal): Promise<void> {
  signal.throwIfAborted();
  const assertion = await navigator.credentials.get({ publicKey: requestOptions(start.options.publicKey), signal });
  if (!(assertion instanceof PublicKeyCredential)) throw new AuthError("Passkey approval was cancelled.");
  signal.throwIfAborted();
  await post("action-approve-finish", { token, ceremony: start.ceremony, proof: credentialProof(assertion) }, {}, signal);
}

/** Refuses the pending request without running its action. */
export const refuseActionApproval = (token: string, signal: AbortSignal): Promise<{ state: "refused" }> =>
  post("action-approval-refuse", { token }, {}, signal);

/** An address grants no authority. Keep it in memory and bind the returned review to the signed-in account. */
export interface ScopedApproval {
  readonly token: string;
  readonly account: string;
  readonly server: string;
}

/** The review contract separates the requester's claims from the server's observations. */
type Phase = "loading" | "pending" | "approved" | "refused" | "expired" | "unavailable";

/** Every visible description is about the action in the decoded server review. */
function actionTitle(action: ActionApprovalReview["action"]): string | undefined {
  switch (action.kind) {
    case "invite": return "Invite a person";
    case "role": return "Change role";
    case "cancel": return "Cancel invitation";
    case "remove": return "Remove a person";
    case "ssh.root.install": return "Install as root";
    case "remote.host.remove": return "Remove a host";
    case "mesh.node.delete": return "Remove a host from Mesh";
  }
}

/** A denied reload has no outcome detail. Use a definite state only when this page observed it. */
function phaseFor(error: unknown, review?: ActionApprovalReview): Phase {
  if (error instanceof AuthError && (error.status === 401 || error.status === 403)) {
    if (review && review.expires <= Date.now() / 1000) return "expired";
  }
  return "unavailable";
}

/** Copy for the states the browser can prove from the review and its own action result. */
const statusText: Record<Phase, string> = {
  loading: "Reading the request…",
  pending: "Waiting for you. Approve with your passkey to continue.",
  approved: "Approved with your passkey. Return to the surface that asked for approval.",
  refused: "You refused this request.",
  expired: "This request expired. Ask for a new approval link.",
  unavailable: "This request is unavailable. Check the signed-in account or ask for a new link.",
};

/** Mounts the shared facts and review controls, then aborts all pending work on teardown. */
export function mountScopedApproval(body: HTMLElement, request: ScopedApproval, back: () => void): () => void {
  const life = new AbortController();
  const { signal } = life;
  const status = el("p", "sh-approval-banner");
  status.setAttribute("role", "status");
  const content = el("div", "sh-approval");
  body.append(status, content);
  const facts = createKeyValueList("Approval facts");
  content.append(facts.root);
  let phase: Phase = "loading";
  let review: ActionApprovalReview | undefined;
  let start: AuthStart | undefined;
  let controls: ImpactReview | undefined;
  let busy = false;

  /** Paint server facts with text nodes. Only the short comparison code can be copied. */
  const paintFacts = (snapshot: ActionApprovalReview): void => {
    const { action } = snapshot;
    const target = action.username ?? action.host ?? (typeof action.target === "string" ? action.target : action.target?.value);
    const rows: KeyValueRow[] = [
      { group: "Request", key: "Server", value: request.server },
      { group: "Request", key: "Requester", value: snapshot.requester },
      { group: "Request", key: "Reported key name", value: snapshot.device },
      { group: "Request", key: "Reported surface", value: snapshot.reported_surface },
      { group: "Request", key: "Seen by the server from", value: snapshot.observed_source ?? "Not available" },
      { group: "Request", key: "Code", value: snapshot.user_code, copy: snapshot.user_code },
      { group: "Request", key: "Expires", value: new Date(snapshot.expires * 1000).toLocaleString() },
      { group: "Action", key: "Action", value: actionTitle(action)! },
      ...(target ? [{ group: "Action", key: "Target", value: target }] : []),
      ...(action.role ? [{ group: "Action", key: "Role", value: action.role === "admin" ? "Admin" : "Member" }] : []),
      ...(action.effect ? [{ group: "Action", key: "Effect", value: action.effect }] : []),
    ];
    facts.set(rows);
    const note = el("p", "sh-approval-note", "The requester supplies the key name and surface. These claims do not identify the device.");
    facts.root.after(note);
  };

  /** An explicit decision may use the prepared challenge once. Cancel just leaves the page. */
  const decide = async (approve: boolean): Promise<void> => {
    if (busy || phase !== "pending" || !start || signal.aborted) return;
    busy = true;
    draw(approve ? "Waiting for your passkey…" : "Refusing this request…");
    try {
      if (approve) await finishActionApproval(request.token, start, signal);
      else await refuseActionApproval(request.token, signal);
      phase = approve ? "approved" : "refused";
      // The answer stands at the page's top; the buttons are at its end, past a phone's fold.
      body.scrollTo({ top: 0 });
      start = undefined;
    } catch (error: unknown) {
      if (signal.aborted) return;
      if (approve && error instanceof DOMException && error.name === "NotAllowedError") {
        busy = false;
        draw("The passkey prompt closed. You can try again.");
        return;
      }
      phase = phaseFor(error, review);
      start = undefined;
    }
    if (!signal.aborted) { busy = false; draw(); }
  };

  /** Only a fresh, pending review exposes action buttons. */
  function draw(message = statusText[phase]): void {
    status.textContent = message;
    status.dataset.state = phase;
    controls?.dispose();
    controls?.root.remove();
    const actions: ImpactAction[] = [{ label: phase === "pending" ? "Cancel" : "Back", tone: "secondary", disabled: busy, run: back }];
    if (phase === "pending") actions.push(
      { label: "Refuse", tone: "danger", disabled: busy, run: () => { void decide(false); } },
      { label: "Approve with passkey", tone: "primary", disabled: busy, run: () => { void decide(true); } },
    );
    controls = createImpactReview({ sections: [], actions });
    content.append(controls.root);
  }

  draw();
  void reviewActionApproval(request.token, signal).then(async (snapshot) => {
    if (signal.aborted) return;
    if (snapshot?.user_id !== request.account || !snapshot.action || !actionTitle(snapshot.action)
      || !Number.isSafeInteger(snapshot.expires) || typeof snapshot.user_code !== "string") {
      phase = "unavailable";
      draw();
      return;
    }
    review = snapshot;
    const challenge = await startActionApproval(request.token, signal);
    if (signal.aborted) return;
    if (challenge.user_id && challenge.user_id !== request.account) { phase = "unavailable"; draw(); return; }
    start = challenge;
    paintFacts(snapshot);
    phase = "pending";
    draw();
  }).catch((error: unknown) => {
    if (!signal.aborted) { phase = phaseFor(error, review); draw(); }
  });
  return () => { life.abort(); controls?.dispose(); facts.dispose(); status.remove(); content.remove(); };
}

/** Shows the same review in the auth card when the canvas is selected. */
export function mountStandaloneApproval(host: HTMLElement, request: ScopedApproval, back: () => void): () => void {
  const screen = el("section", "auth-screen");
  const pane = el("section", "auth-card auth-signin ui-overlay-surface");
  pane.append(el("h1", "", "Approve this action"));
  screen.append(pane);
  host.replaceChildren(screen);
  const css = Object.assign(document.createElement("link"), { rel: "stylesheet", href: "./ui-shell.css" });
  document.head.append(css);
  const dispose = mountScopedApproval(pane, request, back);
  return () => { dispose(); css.remove(); screen.remove(); };
}
