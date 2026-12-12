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

/** What the notice's one button does: a refusal's action, or a new shell after the session ended (#907). */
type NoticeAction = RefusalAction | "new-shell";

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
    view.body.textContent = "This device is unavailable. Check the device in Console, then try again.";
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
  /** The "Can't reach" words the watchdog last showed, so that its clear never removes another notice. */
  let unreachableText: string | undefined;
  let adopted = view.sessionId;
  let releaseMembership: (() => void) | undefined;
  let disposed = false;
  /** The binding once `sessions.bind` has returned; a notice shown before then cannot ask it what it supports. */
  let bound: SessionBinding | undefined;
  button.addEventListener("click", () => next?.());
  notice.append(hint, button);

  /** Sets the title and reflects a final census answer without trying to open a different shell. */
  const paint = (): void => {
    const record = model.sessionId ? inventory.get(model.host, model.sessionId) : undefined;
    view.setTitle(record?.name ?? model.session ?? "Terminal", model.host);
    if (record?.gone) message("This session has ended.", "new-shell");
    else paintStatus();
  };

  /** Uses the same connection-state mapping as the existing terminal header. */
  const paintStatus = (): void => {
    if (!view.setStatus) return;
    const state = linkView({ binding, ended: false, refusal: shownReason, now: performance.now() });
    view.setStatus(state.status);
  };

  /**
   * Starts a fresh shell on the same device in this window, after its session ended (#907). The binding keeps the
   * renderer and opens a new session; its id arrives through `changed`, which adopts it as for any new shell, so the
   * window's address follows. The ended session's membership goes first: this window no longer shows it. A refusal of
   * the new shell comes back through `refused` with its own reason.
   */
  const newShell = (): void => {
    if (!bound?.openNew) { message("This window can't start a shell. Close it and open a new one."); return; }
    releaseMembership?.();
    releaseMembership = undefined;
    message(undefined);
    bound.openNew();
  };

  /** Shows one plain reason and one action supplied by the existing refusal policy, or a new shell for an ended session. */
  const message = (text: string | undefined, action?: NoticeAction): void => {
    shownReason = text;
    if (text === undefined) notice.remove();
    else if (!notice.isConnected) view.body.append(notice);
    hint.textContent = text ?? "";
    next = undefined;
    // A binding that cannot start a shell gets no button at all rather than one that fails when pressed; every live binding can.
    if (action === "new-shell" && bound?.openNew !== undefined) { button.textContent = "New shell"; next = newShell; }
    if (action === "retry") { button.textContent = "Try again"; next = () => { message(undefined); binding.retry?.(); }; }
    if (action === "sessions") { button.textContent = "Sessions"; next = () => view.openSessions(); }
    if (action === "add-host" && services.addHost) { button.textContent = "Add a device"; next = () => services.addHost?.(); }
    // A host whose identity doesn't match (#580 JPIN B): the only way forward is adding it again. There is deliberately
    // no "Try again" and no override: the window never falls back to the server.
    if (action === "add-again" && services.addHost) { button.textContent = "Add it again"; next = () => services.addHost?.(); }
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
      else if (status < 0) message("This session stopped unexpectedly.", "new-shell");
    },
    refused(text, action) { message(text, action); return true; },
    // The watchdog's clear takes down only its own words: by then the notice may say something newer, such as the ended
    // state the inventory painted, which must stay (#909).
    unreachable(text) {
      if (text !== undefined) { unreachableText = text; message(text, "retry"); return; }
      if (unreachableText !== undefined && shownReason === unreachableText) message(undefined);
      unreachableText = undefined;
    },
  });
  /**
   * Enter on an ended window starts the new shell, as its button does (#907): typing has nowhere else to go, and a
   * keyboard user should not have to find the button. It listens before the terminal does, and only while the notice
   * offers a new shell; a refusal's Try again keeps its button only, so Enter never re-sends a refused open by surprise.
   */
  const onKey = (event: KeyboardEvent): void => {
    // keyCode 229 is a key the input method still owns, which some browsers send with isComposing false.
    if (next !== newShell || event.key !== "Enter" || event.isComposing || event.keyCode === 229 || event.repeat) return;
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    event.preventDefault();
    event.stopPropagation();
    newShell();
  };
  view.body.addEventListener("keydown", onKey, true);
  bound = binding;
  const off = inventory.onChange(paint);
  binding.mount(view.body);
  paint();
  return {
    binding,
    dispose() {
      if (disposed) return;
      disposed = true;
      off();
      view.body.removeEventListener("keydown", onKey, true);
      releaseMembership?.();
      binding.dispose();
      notice.remove();
    },
  };
}
