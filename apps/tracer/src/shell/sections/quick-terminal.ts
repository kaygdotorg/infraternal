// SPDX-License-Identifier: AGPL-3.0-only
/** The optional Quick Terminal drawer follows the signed-in shell while its terminal stays on the host. */
import { writeClipboard } from "../../../../../packages/ui/src/copy-feedback";
import { createFollowTerminal, type FollowSession, type FollowVariant } from "../../../../../packages/ui/src/follow-terminal";
import { hostIconMarkup } from "../../../../../packages/ui/src/host-icons";
import { readLocal, writeLocal } from "../../../../../packages/ui/src/local-pref";
import { bindCombo, platformCombo } from "../../../../../packages/ui/src/shortcuts";
import type { WindowTarget } from "../registry";
import { consoleTarget, terminalIdentity, terminalTarget } from "./console-targets";
import { consoleHosts, mountTerminal, type TerminalAttachment, type TerminalServices } from "./console-terminal";

/** The preference lives on this browser. It is off on first use. */
const PREF = "infraternal.quick-terminal";
/** The preview shapes remain local choices while the owner compares them. */
const SHAPE = "infraternal.quick-terminal-shape";
/** Reports preference changes to the mounted shell. */
const CHANGE = "infraternal:quick-terminal";

/** Whether Settings allows the drawer on this browser. */
export function quickTerminalEnabled(): boolean { return readLocal(PREF) === "1"; }

/** Updates the Developer switch and the current shell. */
export function setQuickTerminalEnabled(on: boolean): void {
  writeLocal(PREF, on ? "1" : "0");
  window.dispatchEvent(new Event(CHANGE));
}

/** Gives the drawer its saved shape, defaulting to the side drawer. */
export function quickTerminalShape(): FollowVariant {
  const value = readLocal(SHAPE);
  return value === "visor" || value === "pip" ? value : "drawer";
}

/** Applies one of the three preview shapes without changing the session. */
export function setQuickTerminalShape(shape: string): void {
  if (shape !== "drawer" && shape !== "visor" && shape !== "pip") return;
  writeLocal(SHAPE, shape);
  window.dispatchEvent(new Event(CHANGE));
}

/** What the shell needs to provide to open, dock, and link to drawer sessions. */
export interface QuickTerminalHost {
  readonly stage: HTMLElement;
  phone(): boolean;
  open(target: WindowTarget, where?: "current" | "beside"): void;
  link(target: WindowTarget): string | undefined;
  report(message: string, error?: boolean): void;
  /** Parks or restores the active tiled view as the drawer takes or releases input. */
  setOverlayActive(active: boolean): void;
  /** The shell can repaint palette and phone entry points on an availability change. */
  refreshNavigation(): void;
}

/** Entry points that do nothing if the user has not enabled the feature or has no live session. */
export interface QuickTerminalController {
  available(): boolean;
  toggle(source: "keyboard" | "pointer"): void;
  dispose(): void;
}

/** Mounts the drawer only when used. All availability and attachment changes are event driven. */
export function mountQuickTerminal(host: QuickTerminalHost, services: TerminalServices): QuickTerminalController {
  const { inventory, sessions } = services;
  let drawer: ReturnType<typeof createFollowTerminal> | undefined;
  let attachment: TerminalAttachment | undefined;
  let open = false;
  let enabled = quickTerminalEnabled();
  let entries: FollowSession[] = [];

  /** An accepted drawer selection names a real session on an unambiguous, admitted host. */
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
    const ref = drawer?.state().ref;
    if (open && ref && !selection(ref)) drawer?.close("keyboard");
    if (notify && wasAvailable !== (entries.length > 0)) host.refreshNavigation();
  };

  /** Detaches the drawer without ending the shell or holding focus away from the current arrangement. */
  const release = (): void => {
    drawer?.close("keyboard");
    drawer?.dispose();
    drawer = undefined;
    attachment = undefined;
    if (open) { open = false; host.setOverlayActive(false); }
  };
  /** Applies the local settings switch live. */
  const change = (): void => {
    enabled = quickTerminalEnabled();
    if (!enabled) release();
    else drawer?.setVariant(quickTerminalShape());
    refresh();
  };
  window.addEventListener(CHANGE, change);
  const offInventory = inventory.onChange(refresh);
  const offSessions = sessions.onChange(refresh);
  refresh(false);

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
          openSessions: () => { drawer?.close(); host.open(consoleTarget); },
          close: () => drawer?.close("keyboard"),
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
        if (!state.open) drawer?.root.querySelector("[data-capturing]")?.removeAttribute("data-capturing");
        attachment?.binding.setVisible(state.open);
        if (state.open !== open) { open = state.open; host.setOverlayActive(open); }
        attachment?.binding.setActive(open);
      },
      onDock(ref) {
        const target = selection(ref);
        if (target) host.open(target, "beside");
      },
      onOpenInConsole(ref) {
        const target = selection(ref);
        if (target) host.open(target, "current");
      },
      onCopyLink(ref) {
        const target = selection(ref);
        const href = target && host.link(target);
        if (!href) return;
        void writeClipboard(new URL(href, location.href).href).then((copied) =>
          host.report(copied ? "Terminal link copied." : "Could not copy the terminal link.", !copied));
      },
    }, quickTerminalShape());
    host.stage.append(widget.root);
    return widget;
  };

  /** Toggles the visible drawer without exposing a dead shortcut when there is no session. */
  const toggle = (source: "pointer" | "keyboard"): void => {
    if (!entries.length) return;
    (drawer ??= make()).toggle(source);
  };
  const offKey = bindCombo(platformCombo({ code: "Backquote", key: "`", ctrl: true }, { code: "Backquote", key: "`", mod: true }),
    (event) => { if (!event.repeat) toggle("keyboard"); },
    (event) => !event.defaultPrevented && entries.length > 0 &&
      (open || (!host.stage.closest("[data-shell-capture]") && !document.querySelector("[data-capturing]"))));
  return {
    available: () => entries.length > 0,
    toggle,
    dispose() {
      window.removeEventListener(CHANGE, change);
      offKey();
      offInventory();
      offSessions();
      release();
    },
  };
}
