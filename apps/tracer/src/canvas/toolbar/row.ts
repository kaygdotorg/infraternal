/**
 * The toolbar's canvas row (touch) and the desktop buttons beside the top pill: the same canvas actions in both
 * places (D177). Row items: search, views, previous and next window, canvas lock, overview, input lock, split
 * right and down, new window right and below (D212), sessions (only with an inventory), add host (only when the flow exists), sidebar. Items disable while the input lock is on, and
 * the window actions when the active window is not a terminal.
 */
import { ICONS, withLockBadge } from "../../../../../packages/ui/src/icons";
import { isMacPlatform } from "../../../../../packages/ui/src/platform";
import { refreshTip } from "../../../../../packages/ui/src/tooltip";
import type { ToolbarItem, ToolbarRow } from "../../core-screen";
import type { Ctx, WinRec } from "../context";
import { onDemand } from "../../on-demand";
import { el } from "../dom";
import { isInteractive, isTerminal } from "../views/body";
import { SESSION_ICON } from "../views/icons";
import { bindingText } from "./shortcuts";
import { createPhoneContextBar, PHONE_CONTEXT_QUERY, type PhoneContextBar } from "./phone-context-bar";

/** Owns the Canvas actions in the toolbar and the phone card. */
export interface ToolbarModule {
  /** Repaints item state (lock, selection) from the shared state. */
  update(): void;
  /** The compact controls exist only on canvases that enable the phone layout. */
  phone?: PhoneContextBar;
  dispose(): void;
}

/** Builds the canvas toolbar row (previous and next window, the four window actions, search, sessions and the rest) for the canvas `cx`. */
export function createToolbar(cx: Ctx, phoneContext: boolean): ToolbarModule {
  const { stage, signal, state, core } = cx;
  const openPalette = (): void => { document.dispatchEvent(new KeyboardEvent("keydown", { key: "k", metaKey: isMacPlatform(), ctrlKey: !isMacPlatform(), bubbles: true })); };

  // Desktop: the canvas lock toggle sits next to the top pill. The view switcher is the top pill itself (a second round button for it did the same and was removed).
  const lockBtn = el("button", "ui-pill ui-pill-icon cl-snap");
  lockBtn.type = "button";
  lockBtn.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${withLockBadge(ICONS.canvas)}</svg>`;
  stage.querySelector(".tabs")?.prepend(lockBtn);
  lockBtn.addEventListener("click", () => cx.nav.setCanvasLock(!state.canvasLock), { signal });

  // The "+" beside the top pill opens a shell (D390). Without app windows: with one admitted host it opens that host's shell straight away. With several it opens
  // the command palette showing only the "Open shell on <host>" rows, one per admitted host (offline and locked ones too, as every list of
  // hosts shows them), so choosing where to work is the one palette the person already knows (TASTE: no second door to the same room).
  const add = stage.querySelector<HTMLButtonElement>(".tab-add");
  /** Opens the same window picker from either the desktop or phone Add button. */
  const addWindow = (anchor: HTMLButtonElement, source: "keyboard" | "pointer"): void => {
    if (cx.adapters.appWindows?.available()) {
      void cx.appWindows?.load().then((runtime) => { if (runtime && anchor.isConnected) runtime.togglePicker(anchor, source); });
      return;
    }
    const hosts = cx.adapters.sessions.hosts().filter((host) => !host.state);
    if (hosts.length === 1) { cx.win.open(hosts[0]!.name); return; }
    if (hosts.length > 1) void onDemand(() => import("./palette-rows.on-demand")).then((m) => { if (!signal.aborted) core.showPalette(m.openShellEntries(cx)); });
  };
  if (add) {
    add.disabled = false;
    add.setAttribute("aria-label", "New window");
    add.dataset.tip = "New window";
    add.addEventListener("click", (e) => addWindow(add, e.detail === 0 ? "keyboard" : "pointer"), { signal });
  }

  const windowAction = (run: (w: WinRec) => unknown): void => { const w = state.activeWin; if (w && isTerminal(w)) void run(w); };
  /** The session manager of the active window, from its own action (the card places the popover under it). */
  const openSessions = (): void => {
    const w = state.activeWin;
    const anchor = w?.card.header.querySelector<HTMLButtonElement>("[data-action='sessions']");
    if (w && isTerminal(w)) cx.sessionUi?.toggleManager(w, anchor);
  };
  const items: ToolbarItem[] = [
    { id: "search", label: "Search and actions", icon: ICONS.search, onSelect: openPalette },
    { id: "views", label: "Views", icon: ICONS.views, onSelect: () => cx.viewList.toggle() },
    { id: "previous", label: "Previous window", icon: ICONS.previous, onSelect: () => { if (!cx.inputLock.state) cx.win.step(-1); } },
    { id: "next", label: "Next window", icon: ICONS.next, onSelect: () => { if (!cx.inputLock.state) cx.win.step(1); } },
    { id: "canvas-lock", label: "Canvas lock", icon: withLockBadge(ICONS.canvas), pressed: true, onSelect: () => { if (!cx.inputLock.state) cx.nav.setCanvasLock(!state.canvasLock); } },
    { id: "overview", label: "All views", icon: ICONS.overview, onSelect: () => { if (!cx.inputLock.state) cx.nav.showOverview(); } },
    { id: "input-lock", label: "Input lock", icon: ICONS.terminal, onSelect: () => cx.inputLock.toggle() },
    { id: "split-right", label: "Split right", icon: ICONS.splitRight, onSelect: () => windowAction((w) => cx.win.split(w, "right")) },
    { id: "split-down", label: "Split down", icon: ICONS.splitDown, onSelect: () => windowAction((w) => cx.win.split(w, "down")) },
    { id: "new-window-right", label: "New window right", icon: ICONS.newRight, onSelect: () => windowAction((w) => cx.win.newWindow(w, "right")) },
    { id: "new-window-below", label: "New window below", icon: ICONS.newBelow, onSelect: () => windowAction((w) => cx.win.newWindow(w, "below")) },
    ...(cx.adapters.inventory ? [{ id: "sessions", label: "Sessions", icon: SESSION_ICON.sessions, onSelect: openSessions }] : []),
    ...(cx.adapters.addHost ? [{ id: "add", label: "Add host", icon: ICONS.plus, onSelect: () => cx.adapters.addHost?.() }] : []),
    { id: "sidebar", label: "Sidebar", icon: ICONS.sidebar, onSelect: () => stage.querySelector<HTMLButtonElement>("#sidebar-toggle")?.click() },
  ];
  const row: ToolbarRow = core.setCanvasRow(items);

  const update = (): void => {
    phone?.paint();
    const locked = Boolean(cx.inputLock.state);
    const terminal = Boolean(state.activeWin && isTerminal(state.activeWin));
    const interactive = Boolean(state.activeWin && isInteractive(state.activeWin));
    lockBtn.setAttribute("aria-pressed", String(state.canvasLock));
    lockBtn.dataset.tip = `${state.canvasLock ? "Canvas lock on" : "Canvas lock off"} (${bindingText("canvas-lock")})`;
    lockBtn.setAttribute("aria-label", lockBtn.dataset.tip);
    refreshTip(lockBtn);
    lockBtn.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${state.canvasLock ? withLockBadge(ICONS.canvas) : ICONS.canvas}</svg>`;
    row.update("canvas-lock", { pressed: state.canvasLock, label: state.canvasLock ? "Canvas lock on" : "Canvas lock off", disabled: locked, icon: state.canvasLock ? withLockBadge(ICONS.canvas) : ICONS.canvas });
    row.update("previous", { disabled: locked });
    row.update("next", { disabled: locked });
    row.update("overview", { disabled: locked });
    row.update("input-lock", { pressed: locked, disabled: !interactive && !locked, label: locked ? "Input lock on" : "Input lock off", icon: locked ? withLockBadge(ICONS.terminal) : ICONS.terminal });
    row.update("split-right", { disabled: !terminal });
    row.update("split-down", { disabled: !terminal });
    row.update("new-window-right", { disabled: !terminal });
    row.update("new-window-below", { disabled: !terminal });
    if (cx.adapters.inventory) row.update("sessions", { disabled: !terminal });
  };
  const phone = phoneContext && matchMedia(PHONE_CONTEXT_QUERY).matches ? createPhoneContextBar(cx, addWindow) : undefined;
  const offLock = cx.nav.onLockChange(update);
  update();
  return { update, ...(phone ? { phone } : {}), dispose() { phone?.dispose(); offLock(); row.dispose(); lockBtn.remove(); if (add) { add.disabled = true; add.removeAttribute("data-tip"); } } };
}
