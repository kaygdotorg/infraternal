// SPDX-License-Identifier: AGPL-3.0-only
/** The optional Quick Terminal is one floating card that follows the signed-in shell while its terminal stays on the host (D428). */
import { writeClipboard } from "../../../../../packages/ui/src/copy-feedback";
import { createFollowTerminal, type FollowSession, type MorphAnchor } from "../../../../../packages/ui/src/follow-terminal";
import { hostIconMarkup } from "../../../../../packages/ui/src/host-icons";
import { readLocal, writeLocal } from "../../../../../packages/ui/src/local-pref";
import { bindCombo, bindShortcut, platformCombo, registerShortcuts } from "../../../../../packages/ui/src/shortcuts";
import type { ShellDestination } from "../layout";
import type { WindowTarget } from "../registry";
import { consoleTarget, terminalIdentity, terminalTarget } from "./console-targets";
import { consoleHosts, mountTerminal, type TerminalAttachment, type TerminalServices } from "./console-terminal";

/** The preference lives on this browser. It is off on first use. */
const PREF = "infraternal.quick-terminal";
/** Reports preference changes to the mounted shell. */
const CHANGE = "infraternal:quick-terminal";

/** Whether Settings allows the card on this browser. */
export function quickTerminalEnabled(): boolean { return readLocal(PREF) === "1"; }

/** Updates the Developer switch and the current shell. */
export function setQuickTerminalEnabled(on: boolean): void {
  writeLocal(PREF, on ? "1" : "0");
  window.dispatchEvent(new Event(CHANGE));
}

/** What the shell needs to provide to open, dock, and link to its sessions. */
export interface QuickTerminalHost {
  readonly stage: HTMLElement;
  phone(): boolean;
  open(target: WindowTarget, where?: "current" | "beside"): void;
  /** Puts a docked card at a place in the row; returns the window it became. */
  insert(target: WindowTarget, to: ShellDestination): string | undefined;
  /** The window with the keys, after `open`. */
  focused(): string | null;
  /** A window's element, for the card to fly into. */
  tile(id: string): HTMLElement | undefined;
  /** Shows where the card would dock while its header is dragged. */
  dragCard(event: PointerEvent, drop: (destination: ShellDestination) => void): void;
  link(target: WindowTarget): string | undefined;
  report(message: string, error?: boolean): void;
  /** Parks or restores the active tiled view as the card takes or releases input. */
  setOverlayActive(active: boolean): void;
  /** The shell can repaint palette and phone entry points on an availability change. */
  refreshNavigation(): void;
}

/** Entry points that do nothing if the user has not enabled the feature or has no live session. */
export interface QuickTerminalController {
  available(): boolean;
  toggle(source: "keyboard" | "pointer", from?: MorphAnchor): void;
  /** The sessions the palette can open in the card. */
  sessions(): readonly FollowSession[];
  /** Shows one session, growing out of a box when one is given. */
  show(ref: string, source: "keyboard" | "pointer", from?: MorphAnchor): void;
  isOpen(): boolean;
  /** Docks the open card as a window beside the one with the keys. */
  dock(source?: "keyboard" | "pointer"): void;
  /** Phone: the sheet follows a finger from the right edge, from 0 to 1. */
  peek(progress: number): void;
  /** Phone: lets go of the sheet, with the finger's speed in pixels for each millisecond. */
  settle(open: boolean, velocity: number): void;
  dispose(): void;
}

/** Mounts the card only when used. All availability and attachment changes are event driven. */
export function mountQuickTerminal(host: QuickTerminalHost, services: TerminalServices): QuickTerminalController {
  const { inventory, sessions } = services;
  let card: ReturnType<typeof createFollowTerminal> | undefined;
  let attachment: TerminalAttachment | undefined;
  let open = false;
  let held = false;
  let enabled = quickTerminalEnabled();
  let entries: FollowSession[] = [];

  /** An accepted selection names a real session on an unambiguous, admitted host. */
  const selection = (ref: string): WindowTarget | undefined => {
    const identity = terminalIdentity(ref);
    return identity && entries.some((entry) => entry.ref === ref) ? terminalTarget(identity.hostId, identity.sessionId) : undefined;
  };

  /** Looks up the live inventory on change, never from a timer. */
  const refresh = (notify = true): void => {
    const wasAvailable = entries.length > 0;
    const hosts = enabled ? consoleHosts(services) : [];
    entries = hosts.flatMap(({ host: entry, label, records }) => entry.online === false ? [] :
      records.map((session) => ({
        ref: terminalTarget(entry.id, session.id).ref,
        host: label,
        name: session.name,
        iconMarkup: hostIconMarkup(entry.os ?? "unknown", "ui-host-mark"),
      })));
    const ref = card?.state().ref;
    if (open && ref && !selection(ref)) card?.close("keyboard");
    if (notify && wasAvailable !== (entries.length > 0)) host.refreshNavigation();
  };

  /** Detaches the card without ending the shell or holding focus away from the current arrangement. */
  const release = (): void => {
    card?.close("keyboard");
    card?.dispose();
    card = undefined;
    attachment = undefined;
    open = false;
    hold(false);
  };
  /** Applies the local settings switch live. */
  const change = (): void => {
    enabled = quickTerminalEnabled();
    if (!enabled) release();
    refresh();
  };
  window.addEventListener(CHANGE, change);
  const offInventory = inventory.onChange(refresh);
  const offSessions = sessions.onChange(refresh);
  refresh(false);

  /** Gives the keys to the card's terminal or to the windows behind it, which stay in use beside the card. */
  const hold = (on: boolean): void => {
    attachment?.binding.setActive(on);
    if (held === on) return;
    held = on;
    host.setOverlayActive(on);
  };
  /** The keys follow the focus: the card has them while focus is in it, a window when it is used. */
  const follow = (event: FocusEvent): void => {
    if (!open || !card || !(event.target instanceof Node)) return;
    if (card.root.contains(event.target)) hold(true);
    else if (event.target instanceof Element && event.target.closest(".sh-column > .ui-window")) hold(false);
  };
  host.stage.addEventListener("focusin", follow);

  /** Creates the shared controller when a shortcut, palette action or phone gesture asks for it. */
  const make = (): ReturnType<typeof createFollowTerminal> => {
    const widget = createFollowTerminal({
      stage: host.stage,
      phone: host.phone,
      sessions: () => entries,
      mountBody(ref) {
        const root = document.createElement("div");
        root.className = "sh-body";
        root.style.position = "relative";
        const identity = terminalIdentity(ref);
        const mounted = identity ? mountTerminal(services, {
          body: root,
          ...identity,
          setTitle() {},
          openSessions: () => { card?.close(); host.open(consoleTarget); },
          close: () => card?.close("keyboard"),
        }) : undefined;
        attachment = mounted;
        return {
          root,
          focus() { if (!host.phone()) mounted?.binding.focus(); },
          setCapturing(on) {
            root.toggleAttribute("data-capturing", on);
            if (on && !host.phone()) mounted?.binding.focus();
          },
          dispose() {
            mounted?.dispose();
            if (attachment === mounted) attachment = undefined;
          },
        };
      },
      onStateChange(state) {
        if (!state.open) card?.root.querySelector("[data-capturing]")?.removeAttribute("data-capturing");
        attachment?.binding.setVisible(state.open);
        open = state.open;
        hold(open);
      },
      onDock(ref, landing) {
        const target = selection(ref);
        if (!target) return undefined;
        if (landing) return host.insert(target, landing as ShellDestination);
        host.open(target, "beside");
        return host.focused() ?? undefined;
      },
      tileBox(id) {
        const tile = host.tile(id);
        if (!tile) return undefined;
        const { left, top, width, height } = tile.getBoundingClientRect();
        return { left, top, width, height, radius: Number.parseFloat(getComputedStyle(tile).borderTopLeftRadius) || 0 };
      },
      beginDockDrag(_ref, _label, event) { host.dragCard(event, (destination) => card?.dock(destination)); },
      onCopyLink(ref) {
        const target = selection(ref);
        const href = target && host.link(target);
        if (!href) return;
        void writeClipboard(new URL(href, location.href).href).then((copied) =>
          host.report(copied ? "Terminal link copied." : "Could not copy the terminal link.", !copied));
      },
    });
    host.stage.append(widget.root);
    return widget;
  };

  /** Toggles the card without exposing a dead shortcut when there is no session. */
  const toggle = (source: "pointer" | "keyboard", from?: MorphAnchor): void => {
    if (!entries.length) return;
    const shown = card ??= make();
    if (from && !shown.state().open) shown.open(undefined, source, from);
    else shown.toggle(source);
  };
  /** Acts on a chord once, also while the card's own terminal takes every key. */
  const ready = (event: KeyboardEvent): boolean => !event.defaultPrevented && entries.length > 0 &&
    (open || (!host.stage.closest("[data-shell-capture]") && !document.querySelector("[data-capturing]")));
  const toggleCombo = platformCombo({ code: "Backquote", key: "`", ctrl: true }, { code: "Backquote", key: "`", mod: true });
  const dockCombo = platformCombo({ code: "Backquote", key: "~", ctrl: true, shift: true }, { code: "Backquote", key: "~", mod: true, shift: true });
  const offKeys = [
    registerShortcuts({ id: "quick-terminal", title: "Quick Terminal", area: "terminal", shortcuts: [
      { id: "toggle-follow-terminal", label: "Toggle quick terminal", keys: "", combo: toggleCombo },
      { id: "dock-follow-terminal", label: "Dock quick terminal as a window", keys: "", combo: dockCombo },
    ] }),
    bindShortcut("toggle-follow-terminal", (event) => { if (!event.repeat) toggle("keyboard"); }, ready),
    bindShortcut("dock-follow-terminal", (event) => { if (!event.repeat) card?.dock(undefined, "keyboard"); }, (event) => open && ready(event)),
    // The default toggle also releases a card that takes every key.
    bindCombo(toggleCombo, (event) => { if (!event.repeat) toggle("keyboard"); },
      (event) => open && ready(event) && Boolean(card?.root.querySelector("[data-capturing]"))),
  ];
  return {
    available: () => entries.length > 0,
    toggle,
    sessions: () => entries,
    show(ref, source, from) { if (selection(ref)) (card ??= make()).open(ref, source, from); },
    isOpen: () => open,
    dock(source) { card?.dock(undefined, source); },
    peek(progress) { if (entries.length) (card ??= make()).peek(progress); },
    settle(next, velocity) { card?.settle(next, velocity); },
    dispose() {
      window.removeEventListener(CHANGE, change);
      host.stage.removeEventListener("focusin", follow);
      for (const off of offKeys) off();
      offInventory();
      offSessions();
      release();
    },
  };
}

/**
 * The open palette as something the card grows out of: its box and corners, and a copy of its rows that fades out. The
 * palette loses its own transition for this close, so the card is the one thing that moves.
 */
export function paletteAnchor(stage: HTMLElement): MorphAnchor | undefined {
  const palette = stage.querySelector<HTMLElement>("#palette");
  if (!palette || palette.hidden) return undefined;
  const { left, top, width, height } = palette.getBoundingClientRect();
  const ghost = document.createElement("div");
  ghost.className = "ui-follow-ghost palette-ghost";
  for (const child of palette.children) ghost.append(child.cloneNode(true));
  for (const node of ghost.querySelectorAll("[id]")) node.removeAttribute("id");
  ghost.setAttribute("aria-hidden", "true");
  ghost.inert = true;
  palette.style.transition = "none";
  // The close and the next frame have drawn by the second callback; the palette then has its own transition back.
  requestAnimationFrame(() => requestAnimationFrame(() => palette.style.removeProperty("transition")));
  return { box: { left, top, width, height }, radius: Number.parseFloat(getComputedStyle(palette).borderTopLeftRadius) || 0, ghost };
}
