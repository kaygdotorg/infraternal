// SPDX-License-Identifier: AGPL-3.0-only
/** Mount the existing People roster and its real invite and role flows in a shell window. */
import { el } from "../../canvas/dom";
import type { CoreScreen } from "../../core-screen";
import { safeAuthMessage } from "../../onboarding";
import type { MountedView, ViewContext } from "../registry";
import { sectionHeading } from "./section-heading";

/** Start a roster read only when the window opens. The established panel owns its actions and cleanup. */
export async function mountShellPeople(context: ViewContext, core: CoreScreen, invite = false): Promise<MountedView> {
  const { body, signal } = context;
  context.setTitle(invite ? "Invite someone" : "People", invite ? "People" : "Settings");
  sectionHeading(context, "People");
  const status = el("p", "", "Loading people…");
  status.setAttribute("role", "status");
  body.append(status);
  try {
    const { mountPeople } = await import("../../canvas/people/mount.on-demand");
    if (signal.aborted) return { dispose: () => {} };
    const panel = await mountPeople(body, core, () => signal.aborted);
    status.remove();
    if (panel) {
      if (invite) panel.invite();
      return panel;
    }
  } catch (error) {
    if (!signal.aborted) status.textContent = safeAuthMessage(error);
  }
  return { dispose: () => {} };
}
