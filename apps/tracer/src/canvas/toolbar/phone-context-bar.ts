// SPDX-License-Identifier: AGPL-3.0-only
/** The phone's focused-window actions and view controls share a card with the existing terminal key tray. */
import { ICONS } from "../../../../../packages/ui/src/icons";
import { refreshTip } from "../../../../../packages/ui/src/tooltip";
import { keyboardIsOpen, watchKeyboard } from "../../keyboard-viewport";
import type { CameraHooks } from "../camera/camera";
import type { Ctx, WinRec } from "../context";
import { el } from "../dom";
import type { ViewId } from "../model/types";
import { isInteractive, isTerminal } from "../views/body";
import { lineIcon, viewIcon } from "../views/icons";
import { PHONE_CONTEXT_QUERY } from "./phone-context-loader";

/** Paints the current phone context and keeps an expanded window aligned with the visible canvas. */
export interface PhoneContextBar {
  /** Refreshes controls after a view, window or lock change. */
  paint(): void;
  /** Cancels the camera transform for a window expanded in place. */
  frame: NonNullable<CameraHooks["onTransform"]>;
  /** Restores the shared key tray and removes the phone controls. */
  dispose(): void;
}

/** The keyboard affordance opens the terminal's existing input rather than creating a second input. */
const KEYBOARD = '<rect x="2.5" y="5" width="19" height="14" rx="2"/><path d="M6 9h.01M10 9h.01M14 9h.01M18 9h.01M6 13h.01M10 13h.01M14 13h.01M18 13h.01M8 16h8"/>';
/** The same corners as Expand, directed inward. */
const RESTORE = '<path d="M20 10h-6V4M4 14h6v6M14 10l6-6M10 14l-6 6"/>';
/** Points at the keyboard as it is dismissed. */
const DOWN = '<path d="m5 9 7 7 7-7"/>';

/** Connects the approved phone layout to the same commands as the canvas, palette and terminal. */
export function createPhoneContextBar(
  cx: Ctx,
  addWindow: (anchor: HTMLButtonElement, source: "pointer" | "keyboard") => void,
): PhoneContextBar {
  const { stage, core, state, views, signal, camera } = cx;
  const phone = matchMedia(PHONE_CONTEXT_QUERY);
  const bar = stage.querySelector<HTMLElement>("#keybar")!;
  const tray = stage.querySelector<HTMLElement>("#keytray")!;
  const actions = el("div", "phone-context-actions");
  const nav = el("nav", "phone-context-nav");
  nav.setAttribute("aria-label", "Views and search");
  const closeControls = el("div", "phone-context-compact-actions");
  const host = el("div", "phone-context-host");
  host.hidden = true;
  let docked: WinRec | undefined;
  let expanded: WinRec | undefined;
  let keyboardFrame = 0;
  let followsKeyboard = false;
  let lastKeyboardAt = -Infinity;

  /** Builds a shared pill with a warm tooltip, keeping its node stable across focus and keyboard changes. */
  const button = (id: string, label: string, icon: string, select: (e: MouseEvent) => void, text = ""): HTMLButtonElement => {
    const control = el("button", "ui-pill phone-context-button");
    control.type = "button";
    control.dataset.contextAction = id;
    control.dataset.tip = label;
    control.setAttribute("aria-label", label);
    control.innerHTML = icon ? lineIcon(icon) : "";
    if (text) control.append(el("span", "phone-context-text", text));
    control.addEventListener("click", select, { signal });
    return control;
  };

  /** A window remains selected across view switches; only act on one that belongs to the visible view. */
  const focused = (): WinRec | undefined => {
    const win = state.activeWin;
    return win?.owner.view.id === state.currentView && !win.closing ? win : undefined;
  };

  /** Releases the screen presentation without moving, rebuilding or changing the saved window. */
  const collapse = (): void => {
    if (!expanded) return;
    const root = expanded.card.root;
    root.removeAttribute("data-phone-expanded");
    for (const property of ["--phone-window-x", "--phone-window-y", "--phone-window-w", "--phone-window-h", "--phone-window-scale"]) root.style.removeProperty(property);
    stage.removeAttribute("data-phone-fullscreen");
    expanded = undefined;
  };

  /** Keeps the real card and its focused text input in their original DOM position. */
  const frame: PhoneContextBar["frame"] = ({ tx, ty, z, vw, vh }) => {
    if (!expanded) return;
    const style = expanded.card.root.style;
    style.setProperty("--phone-window-x", `${-tx / z}px`);
    style.setProperty("--phone-window-y", `${-ty / z}px`);
    style.setProperty("--phone-window-w", `${vw}px`);
    style.setProperty("--phone-window-h", `${vh}px`);
    style.setProperty("--phone-window-scale", String(1 / z));
  };

  /** Expands within the visible canvas, leaving the phone controls available with or without the keyboard. */
  const toggleFullscreen = (): void => {
    const win = focused();
    if (!win) return;
    if (expanded) {
      collapse();
      cx.nav.focusWindow(win, true);
    } else {
      expanded = win;
      win.card.root.setAttribute("data-phone-expanded", "");
      stage.setAttribute("data-phone-fullscreen", "");
      camera.apply(true);
    }
    paint();
  };

  /** Opens or closes the Canvas overview of Console alone. */
  const arrange = (): void => {
    const consoleView = views.get("console");
    if (!consoleView) return;
    if (!state.canvasLock) {
      cx.nav.begin();
      const win = focused() ?? [...consoleView.wins.values()].find((item) => !item.closing);
      if (win) { cx.win.setActive(win); cx.nav.focusWindow(win); }
      else cx.nav.flyView("console");
      return;
    }
    cx.nav.begin();
    collapse();
    cx.nav.applyCanvasLock(false);
    camera.flyTo(() => camera.fit(cx.view.frameOf(consoleView)));
  };

  /** Dismisses the real focused input; the dock follows the keyboard until the viewport comes back. */
  const hideKeyboard = (): void => {
    const active = document.activeElement;
    if (active instanceof HTMLElement && stage.contains(active)) active.blur();
  };

  /** Settings Back returns to the first window of the component, then to Console. */
  const settingsGroup = () => {
    const rec = views.get("settings");
    const windowId = rec && ((camera.isMoving ? undefined : cx.nav.windowInView(rec)) ?? focused()?.model.id);
    const row = cx.adapters.settings.outline?.rows().find((item) => item.groups.some((group) => group.windowId === windowId));
    return { first: rec?.wins.get(row?.groups[0]?.windowId ?? ""), windowId, parent: row?.title };
  };

  /** Splits the selected terminal down through the normal canvas layout and session path. */
  const split = (): void => {
    const win = focused();
    if (!win || !isTerminal(win)) return;
    collapse();
    // The new window receives the selection. Do not leave text focus on the old session.
    if (win.card.body.contains(document.activeElement)) hideKeyboard();
    void cx.win.split(win, "down");
  };

  /** Moves the actual machine pill so its name, setup state and link indicator stay live. */
  const dockMachine = (win: WinRec | undefined): void => {
    if (docked === win) return;
    if (docked) {
      const { pill, header } = docked.card;
      delete pill.dataset.contextAction;
      pill.classList.remove("phone-context-button");
      header.prepend(pill);
    }
    docked = win;
    host.hidden = !win;
    if (win) {
      const { pill } = win.card;
      pill.classList.add("phone-context-button");
      pill.dataset.contextAction = "host";
      host.append(pill);
    }
  };

  const splitButton = button("split", "Split terminal", ICONS.splitDown, split);
  const full = button("fullscreen", "Full screen", ICONS.expandPage, toggleFullscreen);
  const keyboard = button("keyboard", "Show keyboard", KEYBOARD, () => focused()?.binding?.focus());
  const close = button("close", "Close window", ICONS.close, () => { const win = focused(); if (win) cx.win.close(win); });
  const add = button("add", "Add window", ICONS.plus, (event) => addWindow(add, event.detail === 0 ? "keyboard" : "pointer"), "Add");
  const arrangeButton = button("arrange", "Arrange windows", ICONS.canvas, arrange, "Arrange");
  const previous = button("previous", "Previous window", ICONS.previous, () => cx.win.step(-1));
  const next = button("next", "Next window", ICONS.next, () => cx.win.step(1));
  const back = button("back", "Back to Console", ICONS.previous, () => {
    cx.nav.begin();
    const { first, windowId } = settingsGroup();
    if (first && first.model.id !== windowId) { cx.win.setActive(first); cx.nav.focusWindow(first); }
    else selectView("console");
  }, "Back");
  const section = el("span", "phone-context-section");
  const addHost = button("add-host", "Add host", ICONS.plus, () => cx.adapters.addHost?.(), "Add host");
  const fitMesh = button("fit", "Fit Mesh", ICONS.overview, () => { cx.nav.begin(); cx.nav.flyView("mesh"); }, "Fit");
  const hosts = button("hosts", "Show hosts", ICONS.sidebar, () => stage.querySelector<HTMLButtonElement>("#sidebar-toggle")?.click());
  const compactFull = button("keyboard-fullscreen", "Full screen", ICONS.expandPage, toggleFullscreen);
  const compactSplit = button("keyboard-split", "Split terminal", ICONS.splitDown, split);
  const hide = button("hide-keyboard", "Hide keyboard", DOWN, hideKeyboard);
  closeControls.append(compactFull, compactSplit, hide);
  actions.append(host, splitButton, full, keyboard, close, add, arrangeButton, previous, next, back, section, addHost, fitMesh, hosts, closeControls);

  /** View tabs fly directly to their view. A second Console tap alternates between the window and Canvas. */
  const selectView = (id: ViewId): void => {
    if (id === "console" && state.currentView === id) { arrange(); return; }
    // A person's navigation (#775), taken here, after the second Console tap went to `arrange` (which takes its own).
    cx.nav.begin();
    collapse();
    const view = views.get(id);
    const last = id === "console" ? state.recent.get(id)?.top(1, (key) => {
      const candidate = view?.wins.get(key);
      return !!candidate && !candidate.closing;
    })[0] : undefined;
    const win = (last && view?.wins.get(last)) || [...(view?.wins.values() ?? [])].find((item) => !item.closing);
    if (win && view?.view.layout === "tiled") { cx.win.setActive(win); cx.nav.focusWindow(win); }
    else cx.nav.flyView(id);
  };
  const tabs = (["console", "mesh", "settings"] as const).map((id) => {
    const label = id[0]!.toUpperCase() + id.slice(1);
    return [id, button(id, label, viewIcon(id), () => selectView(id), label)] as const;
  });
  const search = button("search", "Search and actions", ICONS.search, () => core.showPalette());
  search.setAttribute("aria-haspopup", "dialog");
  nav.append(...tabs.map(([, tab]) => tab), search);

  /** Keeps the button's tooltip and accessible name in sync without restarting a visible tooltip gratuitously. */
  const label = (control: HTMLButtonElement, name: string): void => {
    if (control.dataset.tip === name) return;
    control.dataset.tip = name;
    control.setAttribute("aria-label", name);
    refreshTip(control);
  };

  /** Updates visibility in place so typing and horizontal key scrolling survive canvas paints. */
  function paint(): void {
    if (!phone.matches) return;
    const win = focused();
    if (expanded && (expanded !== win || !state.canvasLock)) collapse();
    const settings = state.currentView === "settings";
    const mesh = state.currentView === "mesh";
    const console = state.currentView === "console";
    const context = win && state.canvasLock && !settings && !mesh;
    const terminal = Boolean(context && isTerminal(win));
    const interactive = Boolean(context && isInteractive(win));
    const splitAllowed = terminal && !win?.model.noAccess && !win?.owner.view.team;
    const canvas = console && !context;
    dockMachine(interactive ? win : undefined);
    splitButton.hidden = compactSplit.hidden = !splitAllowed;
    full.hidden = compactFull.hidden = !interactive;
    keyboard.hidden = !terminal || !win?.binding;
    close.hidden = !context || !!win?.owner.view.team || !win?.card.header.querySelector("[data-action='close']");
    for (const control of [full, compactFull]) {
      const name = expanded ? "Exit full screen" : "Full screen";
      if (control.dataset.tip !== name) control.innerHTML = lineIcon(expanded ? RESTORE : ICONS.expandPage);
      label(control, name);
      control.setAttribute("aria-pressed", String(!!expanded));
    }
    add.hidden = !canvas;
    arrangeButton.hidden = !canvas;
    arrangeButton.disabled = !views.get("console")?.wins.size;
    previous.hidden = next.hidden = !canvas || (views.get("console")?.wins.size ?? 0) < 2;
    back.hidden = section.hidden = !settings;
    if (settings) {
      const { first, windowId, parent } = settingsGroup();
      label(back, first && first.model.id !== windowId ? `Back to ${parent}` : "Back to Console");
      section.textContent = win?.model.host ?? views.get("settings")?.wins.get(windowId ?? "")?.model.host ?? "Settings";
    }
    addHost.hidden = !mesh || !cx.adapters.addHost;
    fitMesh.hidden = !mesh;
    hosts.hidden = !mesh && !canvas;
    for (const [id, tab] of tabs) {
      tab.hidden = !views.has(id);
      // The current view shows its label. Only the icon-only tabs need a tooltip.
      tab.toggleAttribute("data-tip-off", id === state.currentView);
      if (id === state.currentView) tab.setAttribute("aria-current", "page"); else tab.removeAttribute("aria-current");
    }
  }

  /** Tracks visual viewport geometry once per frame, including the tail of a native keyboard dismissal. */
  const syncViewport = (): void => {
    keyboardFrame = 0;
    if (!phone.matches) return;
    const viewport = window.visualViewport;
    const short = viewport && viewport.height * viewport.scale < innerHeight - 2;
    const open = keyboardIsOpen();
    const now = performance.now();
    if (open) lastKeyboardAt = now;
    followsKeyboard = open || (followsKeyboard && Boolean(short) && now - lastKeyboardAt < 420);
    stage.toggleAttribute("data-phone-typing", followsKeyboard && (
      Boolean(document.activeElement?.closest(".terminal-host")) || (!open && stage.hasAttribute("data-phone-typing"))
    ));
    stage.style.setProperty("--phone-visible-height", followsKeyboard && viewport ? `${viewport.height}px` : "");
    stage.style.setProperty("--phone-visible-offset", followsKeyboard && viewport ? `${viewport.offsetTop}px` : "");
  };

  /** Coalesces focus and viewport events that land in the same animation frame. */
  const queueViewport = (): void => {
    if (phone.matches && !keyboardFrame) keyboardFrame = requestAnimationFrame(syncViewport);
  };

  /** Only the phone owns this card. A breakpoint change restores the tray to its original slot. */
  const mount = (): void => {
    stage.toggleAttribute("data-phone-context", phone.matches);
    bar.classList.toggle("ui-overlay-surface", phone.matches);
    if (phone.matches) {
      stage.style.height = "";
      stage.style.transform = "";
      actions.insertBefore(tray, closeControls);
      bar.append(actions, nav);
      bar.setAttribute("aria-label", "Phone context bar");
      paint();
      queueViewport();
    } else {
      collapse();
      dockMachine(undefined);
      followsKeyboard = false;
      stage.removeAttribute("data-phone-typing");
      stage.style.removeProperty("--phone-visible-height");
      stage.style.removeProperty("--phone-visible-offset");
      bar.append(tray);
      actions.remove();
      nav.remove();
      bar.setAttribute("aria-label", "Extra terminal keys");
    }
  };

  const stopKeyboard = watchKeyboard(queueViewport);
  phone.addEventListener("change", mount, { signal });
  stage.addEventListener("scroll", () => { if (state.currentView === "settings") paint(); }, { passive: true, capture: true, signal });
  mount();
  return {
    paint,
    frame,
    dispose() {
      collapse();
      dockMachine(undefined);
      cancelAnimationFrame(keyboardFrame);
      stopKeyboard();
      stage.removeAttribute("data-phone-context");
      bar.classList.remove("ui-overlay-surface");
      stage.removeAttribute("data-phone-typing");
      stage.style.removeProperty("--phone-visible-height");
      stage.style.removeProperty("--phone-visible-offset");
      bar.append(tray);
      actions.remove();
      nav.remove();
      bar.setAttribute("aria-label", "Extra terminal keys");
    },
  };
}
