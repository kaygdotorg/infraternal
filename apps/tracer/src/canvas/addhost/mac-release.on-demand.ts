/**
 * Draws the verified Mac join command or the unavailable state. The wizard loads this
 * view only for Add a Mac and when an SSH attempt finds a Mac.
 */
import { copyFeedback, CLIPBOARD, swapIcon } from "../../../../../packages/ui/src/copy-feedback";
import { escapeHtml } from "./icons";
import type { MacRelease } from "./service";

/** Use the server's verdict and its selected channel. Only a verified result creates Copy. */
export function renderMacRelease(section: HTMLElement, { channel, state }: MacRelease, direct: boolean): void {
  const status = section.querySelector<HTMLElement>("[data-mac-status]")!;
  if (state === "empty") {
    status.innerHTML = `<p class="ah-lede">No signed Mac release for ${channel === "edge" ? "Edge" : "Stable"}</p>
      <p class="ah-text">Wait for a signed Mac release on this channel, then retry.</p>`;
    return;
  }

  const content = section.querySelector<HTMLElement>("[data-mac-command]")!;
  status.replaceChildren();
  content.innerHTML = `<p class="${direct ? "ah-lede" : "ah-text"}">${escapeHtml(section.dataset.instruction ?? "")}</p>
    <div class="auth-command ah-local-command" role="group" aria-label="Join command"><code data-join-command tabindex="0"></code><button class="icon-action" type="button" data-ah="copy-join-command" aria-label="Copy command">${swapIcon(CLIPBOARD)}</button></div>
    ${direct ? '<p class="ah-text">Allow the mesh helper, then open the link in Terminal to approve the Mac with your passkey.</p>' : ""}`;
  // The public origin is one literal shell argument, even if it contains an apostrophe.
  const origin = location.origin.replaceAll("'", "'\\''");
  const command = `curl -qfsSL --proto-redir =https https://infraternal.com/install | sh -s -- --channel ${channel} --join '${origin}'`;
  content.querySelector<HTMLElement>("[data-join-command]")!.textContent = command;
  const copy = content.querySelector<HTMLButtonElement>("[data-ah='copy-join-command']")!;
  copy.addEventListener("click", (event) => { void copyFeedback(copy, command, event.detail === 0); });
}
