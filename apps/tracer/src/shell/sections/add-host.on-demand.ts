// SPDX-License-Identifier: AGPL-3.0-only
/** Gives the existing live host enrollment wizard a window in the app shell. */
import { ICONS } from "../../../../../packages/ui/src/icons";
import type { ToastController } from "../../../../../packages/ui/src/toast";
import type { AuthorityControl } from "../../canvas/addhost/authority-unlock";
import type { EnrolledHost, ProvisioningService } from "../../canvas/addhost/service";
import type { HostEntry } from "../../canvas/sessions/adapter";
import type { LiveSessions } from "../../canvas/sessions/live";
import { lineIcon } from "../../canvas/views/icons";
import type { CoreScreen } from "../../core-screen";
import { isCanonicalUuid } from "../../identifiers";
import { onDemand } from "../../on-demand";
import type { MountedView, ViewContext, WindowRegistry, WindowTarget } from "../registry";
import { suffixRoute } from "../route";
import { newTerminalTarget, terminalTarget } from "./console-targets";

/** The action link opens a fresh flow. Its in-progress state is private to its window. */
export const addHostTarget: WindowTarget = { section: "mesh", kind: "add-host", ref: "" };

/** A finished wizard can hand the first session to its existing setup status stream. */
export interface HostSetupHandoff {
  readonly host: string;
  readonly hostId: string;
  onComplete(): void;
  remove?(): { label: string; run(anchor: HTMLElement): void } | undefined;
}

/** Per-account setup handoffs, keyed by the combined host and terminal reference. */
export type HostSetupHandoffs = Map<string, HostSetupHandoff>;

/** Signed-in dependencies supplied by the existing product. */
export interface AddHostServices {
  readonly core: Pick<CoreScreen, "font"> & { readonly toast: ToastController };
  readonly sessions: LiveSessions;
  /** Keeps the host admitted while the server finishes moving its setup to the ordinary catalog. */
  readonly setupPendingHostIds: Set<string>;
  readonly setupHandoffs: HostSetupHandoffs;
  /** The page's one view of the host-connection lock; the wizard's own unlock refreshes it (#807). */
  readonly authority?: Pick<AuthorityControl, "refresh">;
  /** The same Forget/Remove action used on a host elsewhere in the app. */
  readonly removal?: {
    label(): string | undefined;
    forget?(id: string, name: string, anchor: HTMLElement | null, returnFocus?: () => void): void;
    remove(id: string, name: string, anchor: HTMLElement | null, returnFocus?: () => void): unknown;
  };
}

/**
 * The host list entry for a host the wizard just added, used until the server's own list catches up. It carries the
 * install mode, so a host added rootless offers "Allow full access" at once rather than after a reload (#824). The
 * wizard installs as root only with the person's consent, so anything else is the rootless infraternal agent.
 */
export function enrolledEntry(host: EnrolledHost, hostId: string): HostEntry & { address?: string } {
  return {
    id: hostId, name: host.name, os: host.os, mode: host.mode === "root" ? "rootful" : "rootless",
    ...(host.user ? { user: host.user } : {}),
    ...(host.address ? { address: host.address } : {}),
  };
}

/** Registers the live wizard as an on-demand, transient Add hosts window. */
export function registerAddHosts(registry: WindowRegistry, services: AddHostServices): void {
  registry.register({
    ...addHostTarget,
    title: "Add devices",
    icon: ICONS.plus, order: 90,
    route: suffixRoute(["add-host"]),
    navigation: () => "",
    interactive: true,
    persist: false,
    mount: (context) => mountAddHosts(context, services),
  });
}

/** Uses the existing discovery, credential validation, enrollment and cancel flows inside the shell frame. */
async function mountAddHosts(context: ViewContext, services: AddHostServices): Promise<MountedView> {
  const [{ Wizard }, { createRealProvisioning }] = await Promise.all([
    onDemand(() => import("../../canvas/addhost/add-host.on-demand")),
    onDemand(() => import("../../canvas/addhost/real.on-demand")),
  ]);
  if (context.signal.aborted) return { dispose() {} };
  const service: ProvisioningService = createRealProvisioning();
  const results: WindowTarget[] = [];
  let disposed = false;
  let transferred = false;

  /** A ready host can open its original shell only with the identity the server assigned. */
  const admit = (host: EnrolledHost): void => {
    const { hostId } = host;
    if (!isCanonicalUuid(hostId)) {
      services.core.toast.show({ message: "The device did not return its connection identity. Add it again.", tone: "error" });
      return;
    }
    if (isCanonicalUuid(host.sessionId)) services.setupPendingHostIds.add(hostId);
    services.sessions.registerHost(enrolledEntry(host, hostId));
    if (!host.sessionId) {
      results.push(newTerminalTarget(hostId));
      return;
    }
    if (!isCanonicalUuid(host.sessionId)) {
      services.core.toast.show({ message: "The device was added. Open a new terminal from Console.", tone: "error" });
      return;
    }
    const target = terminalTarget(hostId, host.sessionId);
    results.push(target);
    services.setupHandoffs.set(target.ref, {
      host: host.name, hostId,
      onComplete: () => { services.setupPendingHostIds.delete(hostId); },
      remove() {
        if (services.sessions.hosts().some((entry) => entry.id === hostId && entry.serverAgent)) return undefined;
        const label = services.removal?.label();
        return label ? { label, run: (anchor) => { services.removal?.remove(hostId, host.name, anchor); } } : undefined;
      },
    });
  };

  /** Closing a finished flow leaves one stable result in its own slot and any further results beside it. */
  const settle = (): void => {
    if (context.signal.aborted || disposed) return;
    const first = results[0];
    if (!first) { context.close(); return; }
    transferred = true;
    if (first.kind === "terminal") context.replaceTarget(first);
    else { context.open(first, "beside"); context.close(); }
    for (const result of results.slice(1)) context.open(result, "beside");
  };

  const wizard = new Wizard({
    service,
    toast: services.core.toast,
    host: {
      open: () => ({ body: context.body, remove: settle, reveal: () => context.focus() }),
    },
    sink: {
      setupInPill: true,
      prepareTerminal() {
        const font = services.core.font();
        void onDemand(() => import("../../terminal")).then(({ TerminalClient }) => TerminalClient.prepare(font)).catch(() => {});
      },
      enrolled(hosts) { for (const host of hosts) admit(host); },
      openHost: (id) => context.open(newTerminalTarget(id), "beside"),
      hasHost: (id) => services.sessions.hosts().some((host) => host.id === id && !host.state),
      unlocked() { void services.authority?.refresh(); },
    },
    onClosed() {},
  });
  return {
    focus: () => wizard.focus(),
    dispose() {
      disposed = true;
      wizard.dispose();
      if (transferred) return;
      // The account still owns admitted hosts. Only their cancelled view handoffs go away here.
      for (const result of results) {
        services.setupHandoffs.get(result.ref)?.onComplete();
        services.setupHandoffs.delete(result.ref);
      }
    },
  };
}
