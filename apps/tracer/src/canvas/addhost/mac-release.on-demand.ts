/**
 * Draws the verified Mac join command or the unavailable state. The wizard loads this
 * view only for Add a Mac and when an SSH attempt finds a Mac.
 */
import { createCopyCommand } from "../../../../../packages/ui/src/copy-command";
import { escapeHtml } from "./icons";
import type { MacRelease } from "./service";

/** Use the server's verdict and its selected channel. Only a verified result creates Copy. */
export function renderMacRelease(section: HTMLElement, release: MacRelease, direct: boolean): void {
  const status = section.querySelector<HTMLElement>("[data-mac-status]")!;
  if (release.state === "disabled") {
    status.innerHTML = `<p class="ah-lede">Release checks are off on this server.</p>
      <p class="ah-text">Ask the owner to turn on the release plugin to add a Mac.</p>`;
    return;
  }
  if (release.state === "empty") {
    status.innerHTML = `<p class="ah-lede">No signed Mac release for ${release.channel === "edge" ? "Edge" : "Stable"}</p>
      <p class="ah-text">Wait for a signed Mac release on this channel, then retry.</p>`;
    return;
  }

  const content = section.querySelector<HTMLElement>("[data-mac-command]")!;
  status.replaceChildren();
  content.innerHTML = `<p class="${direct ? "ah-lede" : "ah-text"}">${escapeHtml(section.dataset.instruction ?? "")}</p>
    <div data-mac-command-row></div>
    ${direct ? '<p class="ah-text">Allow the mesh helper, then open the link in Terminal to approve the Mac with your passkey.</p>' : ""}`;
  // The public origin is one literal shell argument, even if it contains an apostrophe.
  const origin = location.origin.replaceAll("'", "'\\''");
  const command = `curl -qfsSL --proto-redir =https https://infraternal.com/install | sh -s -- --channel ${release.channel} --join '${origin}'`;
  const { root, code, button } = createCopyCommand(command, { label: "Copy command" });
  root.classList.add("ah-local-command");
  root.setAttribute("role", "group");
  root.setAttribute("aria-label", "Join command");
  code.tabIndex = 0;
  code.dataset.joinCommand = "";
  button.dataset.ah = "copy-join-command";
  content.querySelector("[data-mac-command-row]")!.replaceWith(root);
}
