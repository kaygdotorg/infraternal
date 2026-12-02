// SPDX-License-Identifier: AGPL-3.0-only
/** Owns one keyed window's frame, content lifetime and shared header actions. */
import type { AnchoredPopover } from "../../../../packages/ui/src/anchored-popover";
import { attachEdge } from "../../../../packages/ui/src/edge";
import { ICONS } from "../../../../packages/ui/src/icons";
import { createToolbarCapsule } from "../../../../packages/ui/src/toolbar-capsule";
import { createWindowCard } from "../../../../packages/ui/src/window-card";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import type { MountedView, ViewContext, WindowDefinition } from "./registry";
import { createTitlePill } from "./title-pill";

/** Events the frame hands back to its arrangement. */
export interface FrameActions {
  activate(): void;
  actionMenu(): WindowMenuItem[];
  maximise(): void;
  failed(): void;
  metadataChanged(): void;
}

/** Presentation changes keep the same mounted view and its resources. */
export interface WindowFrame {
  readonly root: HTMLElement;
  readonly title: string;
  readonly icon: string;
  readonly captures: boolean;
  focus(): void;
  capture(active: boolean): void;
  present(active: boolean, visible: boolean): void;
  dispose(): void;
}

/** Builds a frame around one view. The caller places the element before mount runs. */
export function createWindowFrame(
  stage: HTMLElement,
  definition: WindowDefinition,
  context: Omit<ViewContext, "body" | "stage" | "pill" | "signal" | "setTitle" | "setHeading" | "setIcon" | "setStatus" | "setActions">,
  actions: FrameActions,
): WindowFrame {
  const life = new AbortController();
  const { signal } = life;
  const card = createWindowCard({ id: context.id, title: { host: definition.title }, icon: definition.icon, status: "none", lockable: false });
  const pill = createTitlePill(card, definition.title);
  const toolbar = createToolbarCapsule("Window actions");
  card.header.append(toolbar.root);
  const body = document.createElement("div");
  body.className = definition.interactive ? "sh-live-body" : "sh-content";
  body.tabIndex = definition.interactive ? -1 : 0;
  card.root.toggleAttribute("data-interactive", Boolean(definition.interactive));
  card.body.append(body);
  const edge = definition.interactive ? undefined : attachEdge(body, {
    side: "top",
    shield: true,
    fadeOnly: true,
    inset: () => card.header.offsetHeight,
    size: () => Number.parseFloat(getComputedStyle(document.documentElement).fontSize) * (card.header.offsetHeight ? 2 : 3),
    run: () => Number.parseFloat(getComputedStyle(document.documentElement).fontSize) * (card.header.offsetHeight ? 2 : 3),
  });
  if (edge) edge.root.classList.add("sh-header-edge");

  let title = definition.title;
  let icon = definition.icon;
  let mounted: MountedView | undefined;
  let active = false;
  let visible = false;
  let capture = false;
  let menu: AnchoredPopover | undefined;
  let menuLoading = false;
  let focusPending = false;

  /** Shows the title's actions at the same anchor for pointer and keyboard. */
  const openMenu = (event: MouseEvent): void => {
    if (menu) { menu.close(); return; }
    if (menuLoading) return;
    const source = event.detail === 0 ? "keyboard" : "pointer";
    menuLoading = true;
    void import("../../../../packages/ui/src/window-menu.on-demand").then(({ openWindowMenu }) => {
      if (signal.aborted || card.root.hidden) return;
      const items = actions.actionMenu();
      if (mounted?.setCapture) items.unshift({
        id: "capture",
        label: capture ? "Release keys" : context.target.section === "console" ? "Send all keys to the terminal" : "Send all keys to this window",
        icon: ICONS.terminal,
        run: () => context.setCapture(!capture),
      });
      menu = openWindowMenu(stage, card.pill, items, source, () => { menu = undefined; }, { align: "start", withinWindow: false, hug: true, maxWidth: Math.max(240, stage.clientWidth - 24) });
    }, () => undefined).finally(() => { menuLoading = false; });
  };
  card.pill.setAttribute("aria-haspopup", "menu");
  card.pill.addEventListener("click", openMenu, { signal });
  card.header.addEventListener("dblclick", (event) => {
    if (event.target instanceof Element && !event.target.closest("button")) actions.maximise();
  }, { signal });
  card.root.addEventListener("focusin", actions.activate, { signal });
  card.root.addEventListener("pointerdown", actions.activate, { signal });
  const viewContext: ViewContext = {
    ...context, stage, body, pill: card.pill, signal,
    setTitle(next, parent) { title = next; pill.setTitle(next, parent); actions.metadataChanged(); },
    setHeading: pill.setHeading,
    setIcon(next) { icon = next; card.setIcon(next); actions.metadataChanged(); },
    setStatus: card.setStatus,
    setActions: toolbar.set,
  };

  /** Schedules mount after the frame has its position. Teardown also covers late async results. */
  queueMicrotask(() => {
    if (signal.aborted) return;
    void Promise.resolve().then(() => signal.aborted ? undefined : definition.mount(viewContext)).then((view) => {
      if (!view) return;
      if (signal.aborted) { view.dispose(); return; }
      mounted = view;
      view.setVisible?.(visible);
      view.setActive?.(active);
      if (focusPending && active && visible) view.focus?.();
    }, () => { if (!signal.aborted) actions.failed(); });
  });

  return {
    root: card.root,
    get title() { return title; },
    get icon() { return icon; },
    get captures() { return typeof mounted?.setCapture === "function"; },
    focus() {
      if (!mounted) focusPending = true;
      if (mounted?.focus) mounted.focus();
      else card.pill.focus({ preventScroll: true });
    },
    capture(next) {
      if (capture === next) return;
      capture = next;
      card.root.toggleAttribute("data-keyboard-capture", next);
      mounted?.setCapture?.(next);
    },
    present(nextActive, nextVisible) {
      card.root.hidden = !nextVisible;
      card.root.inert = !nextVisible;
      if (visible !== nextVisible) mounted?.setVisible?.(nextVisible);
      if (active !== nextActive) {
        card.setActive(nextActive);
        mounted?.setActive?.(nextActive);
      }
      if (!nextVisible) menu?.close("keyboard");
      active = nextActive;
      visible = nextVisible;
    },
    dispose() {
      life.abort();
      menu?.close("keyboard");
      pill.dispose();
      edge?.dispose();
      mounted?.dispose();
      card.dispose();
    },
  };
}
