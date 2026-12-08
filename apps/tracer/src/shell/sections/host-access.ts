// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The "Full access" window of the app shell (#824, D274, D376): it raises one host's rootless infraternal agent to the root
 * one with the person's sudo or doas password, or the root password, and a passkey tap.
 *
 * It is the consent pane of the machine popover (`canvas/windows/access-level.on-demand.ts`, the approved D286 design) in a
 * window of its own, driven by the product's live service (`canvas/sessions/privilege-live.on-demand.ts`). Console offers it
 * on each host that can take it, and the palette finds it as "Allow full access on <host>". Both the pane and the service
 * load with this window, never before. Closing the pane closes the window; a try that was opened and never made is given
 * back to the server then.
 */
import { ICON_KEY } from "../../../../../packages/ui/src/icons";
import type { LiveSessions } from "../../canvas/sessions/live";
import { onDemand } from "../../on-demand";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { docsPageTarget } from "./docs";

/** The window for one host's upgrade; `ref` is the server's host id. */
export const hostAccessTarget = (hostId: string): WindowTarget => ({ section: "console", kind: "host-access", ref: hostId });

/** What the window needs from the signed-in product. */
export interface HostAccessServices {
  readonly sessions: Pick<LiveSessions, "hosts" | "onChange">;
  /** The account manages hosts (the server still decides). */
  canManageHosts(): boolean;
}

/** Registers the window. It is transient: a reload never reopens a half-done upgrade. */
export function registerHostAccess(registry: WindowRegistry, services: HostAccessServices): void {
  registry.register({
    section: "console", kind: "host-access", title: "Full access", icon: ICON_KEY,
    persist: false,
    mount: (context) => mountHostAccess(context, services),
  });
}

/** Builds the service and the pane for the window's host and opens the pane at its consent step. */
async function mountHostAccess(context: ViewContext, services: HostAccessServices): Promise<MountedView> {
  const hostId = context.target.ref;
  let named: string | undefined;
  /**
   * Names the host in the title and the page's own H1 (as on the Mesh and Access pages; the H1 also gives the pane the
   * content's top edge on a phone). It runs again when the host list changes, because a just-added host is first known by
   * its address and then by the name its infraternal agent reports, and the pane already uses the newer name.
   */
  const name = (): void => {
    const host = services.sessions.hosts().find((entry) => entry.id === hostId);
    if (host?.name === named && named !== undefined) return;
    named = host?.name;
    context.setTitle("Full access", named);
    context.setPageHeading(named ? `Full access on ${named}` : "Full access");
  };
  name();
  const offNames = services.sessions.onChange(name);
  const [{ createPrivilegeCard }, { createLivePrivilege }] = await Promise.all([
    onDemand(() => import("../../canvas/windows/access-level.on-demand")),
    onDemand(() => import("../../canvas/sessions/privilege-live.on-demand")),
  ]);
  if (context.signal.aborted) { offNames(); return { dispose() {} }; }
  const service = createLivePrivilege({ hosts: () => services.sessions.hosts(), onHostsChange: (listener) => services.sessions.onChange(listener), canManage: services.canManageHosts });
  const frame = document.createElement("div");
  frame.className = "sh-host-access";
  const card = createPrivilegeCard(hostId, {
    service,
    loginOf: (id) => services.sessions.hosts().find((entry) => entry.id === id)?.user ?? "your user",
    refresh: () => {},
    docs: () => context.open(docsPageTarget("machines/joining", "giving-a-machine-full-access"), "beside"),
    onClose: () => { if (!context.signal.aborted) context.close(); },
  });
  frame.append(card.el);
  context.body.append(frame);
  card.toggle();
  return {
    focus: () => card.el.querySelector<HTMLElement>("input, .ui-confirm-no")?.focus({ preventScroll: true }),
    dispose: () => { offNames(); card.close(); card.dispose(); },
  };
}
