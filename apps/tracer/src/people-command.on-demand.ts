// SPDX-License-Identifier: AGPL-3.0-only
/** Review and approve the exact People command a CLI key requested. */
import { approvePeopleCommand, checkSession, reviewPeopleCommand, type PeopleCommandReview } from "./auth";
import { BRAND_MARK, KEY_MARK } from "./auth-marks";
import { deviceName, mountOnboarding, safeAuthMessage } from "./onboarding";

/** Say exactly what the passkey tap will approve. */
function describe(action: PeopleCommandReview["action"]): string {
  const role = action.role === "admin" ? "an Admin" : "a Member";
  switch (action.kind) {
    case "invite": return `Invite ${action.username} as ${role}?`;
    case "role": return `Make ${action.username} ${role}?`;
    case "cancel": return `Cancel the invite for ${action.username}?`;
    case "remove": return `Remove ${action.username} from this server?`;
  }
}

/** Load the request only after a signed-in account can review it. */
export async function mountPeopleCommand(host: HTMLElement, token: string): Promise<void> {
  if (!await checkSession()) {
    mountOnboarding(host, false, "", () => {
      void mountPeopleCommand(host, token).catch((error: unknown) => show(undefined, safeAuthMessage(error)));
    });
    return;
  }
  try { show(await reviewPeopleCommand(token)); }
  catch (error: unknown) { show(undefined, safeAuthMessage(error)); }

  /** Use the standard sign-in card for review, refusal and acknowledgement. */
  function show(review?: PeopleCommandReview, problem?: string): void {
    host.innerHTML = `<section class="auth-screen" aria-label="People request">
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
      title.textContent = problem ? "Couldn't approve this command" : "Approved";
      lede.textContent = problem ?? "Return to the terminal that asked for approval.";
      approve.textContent = "Open infraternal";
      approve.onclick = goBack;
      cancel.hidden = true;
      return;
    }
    title.textContent = describe(review.action);
    lede.textContent = `Requested by ${review.device}.`;
    approve.innerHTML = `${KEY_MARK}<span>Confirm with passkey</span>`;
    approve.onclick = async () => {
      approve.disabled = cancel.disabled = true;
      alert.textContent = "";
      try {
        await approvePeopleCommand(token, review, deviceName());
        show();
      } catch (error: unknown) {
        alert.textContent = safeAuthMessage(error);
        approve.disabled = cancel.disabled = false;
      }
    };
  }
}
