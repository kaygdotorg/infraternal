// SPDX-License-Identifier: AGPL-3.0-only
/** Mounts the product terminal for Console and the optional Quick Terminal drawer. */
import type { HostEntry, SessionBinding, SessionService } from "../../canvas/sessions/adapter";
import { byFrecency, type SessionInventory, type SessionRecord } from "../../canvas/sessions/inventory";
import { shouldCloseWindowAfterExit } from "../../canvas/views/body";
import { linkView } from "../../canvas/windows/link";
import type { WindowStatus } from "../../../../../packages/ui/src/window-card";
import type { RefusalAction } from "../../terminal-refusal";

/** Product dependencies for an existing or new terminal attachment. */
export interface TerminalServices {
  readonly sessions: SessionService;
  readonly inventory: SessionInventory;
  addHost?(): void;
}

/** An admitted host and the sessions the live census unambiguously attributes to it. */
export interface ConsoleHost {
  readonly host: HostEntry;
  readonly label: string;
  readonly records: readonly SessionRecord[];
}

/** Builds one snapshot for the Console list, sidebar and drawer, without asking the server. */
export function consoleHosts({ sessions, inventory }: TerminalServices): ConsoleHost[] {
  const hosts = sessions.hosts().filter((host) => !host.state && !host.device);
  const names = new Map<string, number>();
  for (const host of hosts) names.set(host.name, (names.get(host.name) ?? 0) + 1);
  return hosts.map((host) => {
    const duplicate = names.get(host.name) !== 1;
    // The current census keys sessions by name. If the name is shared, it cannot identify the login.
    return {
      host,
      label: duplicate && host.user ? `${host.user}@${host.name}` : host.name,
      records: duplicate ? [] : [...inventory.list(host.name)].filter((record) => !record.gone && record.state !== "exited").sort(byFrecency),
    };
  });
}

/** A frame supplies its actions while this body owns the renderer, visibility and messages. */
export interface TerminalMount {
  readonly body: HTMLElement;
  readonly hostId: string;
  readonly sessionId?: string;
  setTitle(name: string, host: string): void;
  setStatus?(status: WindowStatus): void;
  setupPending?(): boolean;
  adopt?(sessionId: string): void;
  openSessions(): void;
  close(): void;
}

/** One mounted terminal and the view subscriptions that keep it current. */
export interface TerminalAttachment {
  readonly binding: SessionBinding;
  dispose(): void;
}

/** Count local views of each shell so closing one copy cannot mark a still-shown session detached. */
const displayed = new WeakMap<SessionInventory, Map<string, number>>();

/** Records a confirmed attachment and returns its one membership release. */
function trackAttachment(inventory: SessionInventory, host: string, id: string): () => void {
  const existing = displayed.get(inventory);
  const views = existing ?? new Map<string, number>();
  if (!existing) displayed.set(inventory, views);
  views.set(id, (views.get(id) ?? 0) + 1);
  inventory.attach(host, id);
  return () => {
    const remaining = (views.get(id) ?? 1) - 1;
    if (remaining) views.set(id, remaining);
    else { views.delete(id); inventory.detach(host, id); }
  };
}

/** Mounts one attachment. Disposing it leaves the shell running and drops its renderer, transport and subscriptions. */
export function mountTerminal(services: TerminalServices, view: TerminalMount): TerminalAttachment | undefined {
  const { sessions, inventory } = services;
  const model = sessions.open(view.hostId, view.sessionId ? { session: view.sessionId } : undefined);
  if (model.noAccess) {
    view.body.textContent = "This host is unavailable. Check the host in Console, then try again.";
    return undefined;
  }

  const notice = document.createElement("div");
  notice.className = "cl-noaccess";
  notice.setAttribute("role", "status");
  const hint = document.createElement("p");
  hint.className = "cl-noaccess-hint";
  const button = document.createElement("button");
  button.type = "button";
  button.className = "ui-button";
  let next: (() => void) | undefined;
  let shownReason: string | undefined;
  let adopted = view.sessionId;
  let releaseMembership: (() => void) | undefined;
  let disposed = false;
  button.addEventListener("click", () => next?.());
  notice.append(hint, button);

  /** Sets the title and reflects a final census answer without trying to open a different shell. */
  const paint = (): void => {
    const record = model.sessionId ? inventory.get(model.host, model.sessionId) : undefined;
    view.setTitle(record?.name ?? model.session ?? "Terminal", model.host);
    if (record?.gone) message("This session has ended.");
    else paintStatus();
  };

  /** Uses the same connection-state mapping as the existing terminal header. */
  const paintStatus = (): void => {
    if (!view.setStatus) return;
    const state = linkView({ binding, ended: false, refusal: shownReason, now: performance.now() });
    view.setStatus(state.status);
  };

  /** Shows one plain reason and one action supplied by the existing refusal policy. */
  const message = (text: string | undefined, action?: RefusalAction): void => {
    shownReason = text;
    if (text === undefined) notice.remove();
    else if (!notice.isConnected) view.body.append(notice);
    hint.textContent = text ?? "";
    next = undefined;
    if (action === "retry") { button.textContent = "Try again"; next = () => { message(undefined); binding.retry?.(); }; }
    if (action === "sessions") { button.textContent = "Sessions"; next = () => view.openSessions(); }
    if (action === "add-host" && services.addHost) { button.textContent = "Add a host"; next = () => services.addHost?.(); }
    // A host whose identity changed (#580 JPIN B). Mockup only: drawn for review, and it does nothing until the owner
    // approves the design (D452). There is deliberately no "Try again": the window never falls back to the server.
    if (action === "approve-identity") { button.textContent = "Approve"; next = () => undefined; }
    button.hidden = next === undefined;
    paintStatus();
  };

  const binding = sessions.bind(model, {
    view: "console",
    showSessions: view.openSessions,
    changed() {
      if (model.sessionId) {
        if (model.sessionId !== adopted) {
          adopted = model.sessionId;
          view.adopt?.(model.sessionId);
        }
        releaseMembership ??= trackAttachment(inventory, model.host, model.sessionId);
      }
      paint();
    },
    connectionChanged() {
      if (!binding.connected) { paintStatus(); return; }
      if (model.sessionId) releaseMembership ??= trackAttachment(inventory, model.host, model.sessionId);
      message(undefined);
    },
    exited(status) {
      if (shouldCloseWindowAfterExit(status, view.setupPending?.() ?? false)) view.close();
      else if (status < 0) message("This session stopped unexpectedly.");
    },
    refused(text, action) { message(text, action); return true; },
    unreachable(text) { message(text, text ? "retry" : undefined); },
  });
  const off = inventory.onChange(paint);
  binding.mount(view.body);
  paint();
  return {
    binding,
    dispose() {
      if (disposed) return;
      disposed = true;
      off();
      releaseMembership?.();
      binding.dispose();
      notice.remove();
    },
  };
}
