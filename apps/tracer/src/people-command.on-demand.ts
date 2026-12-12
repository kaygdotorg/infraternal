// SPDX-License-Identifier: AGPL-3.0-only
/** Review the exact action and approve or refuse it in the existing sign-in card. */
import { ActionApprovalCancelled, checkSession, finishActionApproval, keyLifetimeLabel, refuseActionApproval, reviewActionApproval, startActionApproval, type ActionApprovalReview, type AuthStart } from "./auth";
import { BRAND_MARK, KEY_MARK } from "./auth-marks";
import { mountOnboarding, safeAuthMessage } from "./onboarding";

/**
 * Say exactly what the passkey tap will approve. A computer is "this device" when the request carries no name (D469 as amended, #955).
 */
export function describeAction(action: ActionApprovalReview["action"]): string {
  const role = action.role === "admin" ? "an Admin" : "a Member";
  switch (action.kind) {
    case "invite": return `Invite ${action.username} as ${role}?`;
    case "role": return `Make ${action.username} ${role}?`;
    case "cancel": return `Cancel the invite for ${action.username}?`;
    case "remove": return `Remove ${action.username} from this server?`;
    case "remote.host.remove": return `Remove ${action.host ?? "this device"}?`;
    case "remote.host.promote": return `Move ${action.host ?? "this device"} to the system service?`;
    case "security.admin-window.update": return `Set the browser admin window to ${keyLifetimeLabel((action.admin_window_minutes ?? 0) * 60)}?`;
    case "mesh.node.delete": return `Remove ${action.target ?? "this device"} from Mesh?`;
  }
}

/** Load the request only after a signed-in account can review it. */
export async function mountActionApproval(host: HTMLElement, token: string): Promise<void> {
  if (!await checkSession()) {
    mountOnboarding(host, false, "", () => {
      void mountActionApproval(host, token).catch((error: unknown) => show(undefined, safeAuthMessage(error)));
    });
    return;
  }
  try {
    const review = await reviewActionApproval(token);
    show(review, undefined, await startActionApproval(token));
  }
  catch (error: unknown) { show(undefined, safeAuthMessage(error)); }

  /** Use the standard sign-in card for review, refusal and acknowledgement. */
  function show(review?: ActionApprovalReview, problem?: string, start?: AuthStart, refused = false): void {
    host.innerHTML = `<section class="auth-screen" aria-label="Action approval">
      <section class="auth-card auth-signin ui-overlay-surface" aria-labelledby="people-command-title">
        <div class="auth-mark">${BRAND_MARK}<span>infraternal</span></div>
        <h1 id="people-command-title"></h1>
        <p class="auth-lede"></p>
        <button type="button" class="auth-primary auth-login"></button>
        <button type="button" class="auth-back">Cancel</button>
        <p class="auth-message" role="alert"></p>
      </section>
    </section>`;
    const title = host.querySelector("h1")!;
    const lede = host.querySelector(".auth-lede")!;
    const approve = host.querySelector<HTMLButtonElement>(".auth-primary")!;
    const cancel = host.querySelector<HTMLButtonElement>(".auth-back")!;
    const alert = host.querySelector<HTMLElement>(".auth-message")!;

    const goBack = (): void => {
      history.replaceState(history.state, "", location.pathname + location.search);
      location.reload();
    };
    cancel.onclick = goBack;
    if (!review) {
      title.textContent = problem ? "Couldn't review this action" : refused ? "Refused" : "Approved";
      lede.textContent = problem ?? "Return to the terminal that asked for approval.";
      approve.textContent = "Open infraternal";
      approve.onclick = goBack;
      cancel.hidden = true;
      return;
    }
    title.textContent = describeAction(review.action);
    const source = review.observed_source ? ` from ${review.observed_source}` : "";
    lede.textContent = [
      `Requested by ${review.requester}${source}. Reported device: ${review.device}. Reported surface: ${review.reported_surface}.`,
      `Code ${review.user_code}.`,
      review.action.effect,
    ].filter(Boolean).join(" ");
    cancel.textContent = "Refuse";
    cancel.onclick = async () => {
      approve.disabled = cancel.disabled = true;
      try {
        await refuseActionApproval(token);
        show(undefined, undefined, undefined, true);
      } catch (error: unknown) {
        alert.textContent = safeAuthMessage(error);
        approve.disabled = cancel.disabled = false;
      }
    };
    approve.innerHTML = `${KEY_MARK}<span>Confirm with passkey</span>`;
    approve.onclick = async () => {
      approve.disabled = cancel.disabled = true;
      alert.textContent = "";
      try {
        if (!start) throw new Error("The approval is no longer available.");
        await finishActionApproval(token, start);
        show();
      } catch (error: unknown) {
        if (error instanceof ActionApprovalCancelled) {
          show(undefined, undefined, undefined, true);
          return;
        }
        alert.textContent = safeAuthMessage(error);
        approve.disabled = cancel.disabled = false;
      }
    };
  }
}
