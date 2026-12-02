// SPDX-License-Identifier: AGPL-3.0-only
/** Owns one keyed window's frame, content lifetime and shared header actions. */
import type { AnchoredPopover } from "../../../../packages/ui/src/anchored-popover";
import { UI_SIZE_EVENT } from "../../../../packages/ui/src/ui-scale";
import { attachEdge } from "../../../../packages/ui/src/edge";
import { ICONS } from "../../../../packages/ui/src/icons";
import type { RowAction } from "../../../../packages/ui/src/row-menu";
import { createToolbarCapsule, type CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import { createWindowCard } from "../../../../packages/ui/src/window-card";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import type { MountedView, ViewContext, WindowDefinition } from "./registry";
import { createTitlePill } from "./title-pill";

/** Events the frame hands back to its arrangement. */
export interface FrameActions {
  activate(): void;
  actionMenu(): RowAction[];
  maximise(): void;
  close(): void;
  split(direction: "right" | "down"): void;
  /** Opens a full-size window beside or below, where a split divides this one. */
  place(direction: "right" | "down"): void;
  failed(): void;
  metadataChanged(): void;
}

/** Presentation changes keep the same mounted view and its resources. */
export interface WindowFrame {
  readonly root: HTMLElement;
  readonly title: string;
  /** The dimmed part after the name: a terminal's session. */
  readonly detail: string | undefined;
  readonly icon: string;
  /** What the window offers for the thing it shows, as its header capsule does. */
  readonly actions: readonly CapsuleAction[];
  readonly captures: boolean;
  focus(): void;
  capture(active: boolean): void;
  present(active: boolean, visible: boolean): void;
  /** Marks a window that is only looked at: its title is in italics and the header says what keeps it. */
  setPreview(on: boolean): void;
  /** Shows whether the window covers the app: the maximise button then restores it. */
  setMaximised(on: boolean): void;
  dispose(): void;
}

/** Builds a frame around one view. The caller places the element before mount runs. */
export function createWindowFrame(
  stage: HTMLElement,
  definition: WindowDefinition,
  context: Omit<ViewContext, "body" | "stage" | "pill" | "signal" | "setTitle" | "setPageHeading" | "setIcon" | "setStatus" | "setActions">,
  actions: FrameActions,
): WindowFrame {
  const life = new AbortController();
  const { signal } = life;
  const card = createWindowCard({ id: context.id, title: { host: definition.title }, icon: definition.icon, status: "none", lockable: false,
    actions: [
      { id: "split-right", label: "Split right", icon: ICONS.splitRight, onSelect: () => actions.split("right"), alt: { label: "New window right", morph: "right", onSelect: () => actions.place("right") } },
      { id: "split-down", label: "Split down", icon: ICONS.splitDown, onSelect: () => actions.split("down"), alt: { label: "New window below", morph: "down", onSelect: () => actions.place("down") } },
      { id: "maximise", label: "Maximise", icon: ICONS.expand, onSelect: () => actions.maximise() },
      { id: "close", label: "Close", icon: ICONS.close, onSelect: () => actions.close() },
    ] });
  card.root.dataset.flat = "";
  const pill = createTitlePill(card, definition.title);
  const toolbar = createToolbarCapsule("Item actions");
  const keep = document.createElement("span");
  keep.className = "sh-keep";
  keep.textContent = "Return keeps";
  card.header.insertBefore(toolbar.root, card.header.querySelector(".ui-window-actions"));
  card.header.insertBefore(keep, toolbar.root);
  const page = document.createElement("div");
  page.className = "sh-body";
  page.dataset.kind = definition.interactive ? "live" : definition.kind;
  const heading = document.createElement("h1");
  heading.className = "sh-h1";
  heading.textContent = definition.title;
  heading.hidden = definition.ownHeading === true;
  page.toggleAttribute("data-quiet", definition.quietHeading === true);
  const body = document.createElement("div");
  body.className = definition.interactive ? "sh-live-body" : "sh-content";
  body.tabIndex = definition.interactive ? -1 : 0;
  card.root.toggleAttribute("data-interactive", Boolean(definition.interactive));
  page.append(heading, body);
  card.body.append(page);
  // Content passes under the header and the title, and on a phone under the bars, through the shared progressive blur.
  // A terminal has no edge: its first line starts under the header and what scrolls away is clipped there.
  const rem = (name: string): number => Number.parseFloat(getComputedStyle(body).getPropertyValue(name)) * Number.parseFloat(getComputedStyle(document.documentElement).fontSize) || 0;
  const run = (): number => rem("--sh-edge-run");
  /** How much of the end something covers: the end padding, when that is more than the page's own inset. */
  const under = (): number => { const end = Number.parseFloat(getComputedStyle(body).paddingBottom) || 0; return end > rem("--sh-inset") + 1 ? end : 0; };
  /** Where the header ends, from the page's top: zero on a phone, whose windows have no header. */
  const headEnd = (): number => card.header.getClientRects().length ? Math.max(0, card.header.getBoundingClientRect().bottom - body.getBoundingClientRect().top) : 0;
  body.toggleAttribute("data-edge-head", !definition.interactive);
  const edges = definition.interactive ? [] : [
    // Short and soft (D432): rows are gone (shell.css masks them) before they touch the pill or the heading in its place, and
    // the blur ramps over one run below the header.
    attachEdge(body, { side: "top", inset: headEnd, shield: true, run, size: run }),
    attachEdge(body, { side: "bottom", shield: true, run, size: () => { const covered = under(); return covered ? covered + run() : 0; } }),
  ];
  stage.addEventListener("sh:edges", () => { for (const edge of edges) edge.update(); }, { signal });

  // An information page has its large heading under the pill at the top (D432). It scrolls up with the content, and once it
  // is under the header it stands in the pill's place, then each group heading that passes; only the top brings the pill
  // back. Transform and opacity only, and nothing runs at rest.
  let passed: string | undefined;
  /** The heading whose words stand in the pill's place. It is not drawn meanwhile, so the words are on screen once. */
  let handed: HTMLElement | undefined;
  /** The gap under the heading in pixels, read once per UI size: a style read in each scroll event costs a frame. */
  let contentGap: number | undefined;
  window.addEventListener(UI_SIZE_EVENT, () => { contentGap = undefined; }, { signal });
  /** Moves the heading with the content and says which heading has gone under the header. Reads come before writes. */
  const followHeading = (): void => {
    const scrolled = body.scrollTop;
    const height = heading.offsetHeight;
    const travel = Math.max(1, height + (contentGap ??= rem("--sh-content-gap")));
    const part = Math.min(1, scrolled / travel);
    const line = card.header.getBoundingClientRect().bottom + 2;
    let from: HTMLElement | undefined;
    if (scrolled > 8) {
      // A heading takes the pill's place once it is mostly under the header; the last one past the line is it.
      const top = page.getBoundingClientRect().top + heading.offsetTop - scrolled;
      if (height && top + height * 0.5 <= line - 12) from = heading;
      for (const group of body.querySelectorAll<HTMLElement>(".sh-group > h2, .ui-ts-title, h2.ui-kv-group, .doc h1, .doc-body > h2")) {
        if (!group.getClientRects().length) continue;
        if (group.getBoundingClientRect().top <= line - 14) from = group;
        else break;
      }
    }
    const next = from?.textContent ?? undefined;
    if (handed !== from) {
      handed?.removeAttribute("data-handed");
      from?.setAttribute("data-handed", "");
      handed = from;
    }
    heading.style.transform = scrolled > 0 ? `translateY(${-scrolled}px)` : "";
    heading.style.opacity = scrolled > 0 ? String(1 - part) : "";
    if (passed === next) return;
    passed = next;
    pill.setHeading(next);
  };
  if (!definition.interactive && !definition.quietHeading) body.addEventListener("scroll", followHeading, { passive: true, signal });
  // A wheel over the header scrolls the page under it.
  if (!definition.interactive) card.header.addEventListener("wheel", (event) => {
    body.scrollBy({ left: event.deltaX, top: event.deltaY });
    event.preventDefault();
  }, { passive: false, signal });

  let title = definition.title;
  let detail: string | undefined;
  let ownTitle = true;
  let itemActions: readonly CapsuleAction[] = [];
  let icon = definition.icon;
  let mounted: MountedView | undefined;
  let active = false;
  let visible = false;
  let capture = false;
  let menu: AnchoredPopover | undefined;
  let menuLoading = false;
  let focusPending = false;

  /** The item's actions, with the keyboard switch first where the view can take every key. */
  const shownActions = (): CapsuleAction[] => [
    ...(mounted?.setCapture ? [{
      id: "all-keys", icon: ICONS.keyboard, pressed: capture,
      label: context.target.section === "console" ? "Send all keys to the terminal" : "Send all keys to this window",
      run: () => context.setCapture(!capture),
    }] : []),
    ...itemActions,
  ];
  /** Redraws the capsule and leaves the keys on the same button. */
  function paintActions(): void {
    const held = toolbar.root.contains(document.activeElement) ? (document.activeElement as HTMLElement).dataset.action : undefined;
    toolbar.set(shownActions());
    if (held) toolbar.root.querySelector<HTMLElement>(`[data-action="${held}"]`)?.focus({ preventScroll: true });
    actions.metadataChanged();
  }

  /** Shows the title's actions at the same anchor for pointer and keyboard. */
  const openMenu = (event: MouseEvent): void => {
    if (menu) { menu.close(); return; }
    if (menuLoading) return;
    const source = event.detail === 0 ? "keyboard" : "pointer";
    menuLoading = true;
    void import("../../../../packages/ui/src/window-menu.on-demand").then(({ openWindowMenu }) => {
      if (signal.aborted || card.root.hidden) return;
      const items: WindowMenuItem[] = actions.actionMenu().map((action) => ({ ...action, run: () => action.run(card.pill) }));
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
    setTitle(next, parent, session) {
      title = next;
      detail = session;
      pill.setTitle(next, parent, session);
      if (ownTitle) heading.textContent = session ?? next;
      actions.metadataChanged();
    },
    setPageHeading(next) { ownTitle = false; heading.textContent = next; },
    setIcon(next) { icon = next; card.setIcon(next); actions.metadataChanged(); },
    setStatus: card.setStatus,
    setActions(next) { itemActions = next; paintActions(); },
  };

  /** Schedules mount after the frame has its position. Teardown also covers late async results. */
  queueMicrotask(() => {
    if (signal.aborted) return;
    void Promise.resolve().then(() => signal.aborted ? undefined : definition.mount(viewContext)).then((view) => {
      if (!view) return;
      if (signal.aborted) { view.dispose(); return; }
      mounted = view;
      if (view.setCapture) paintActions();
      view.setVisible?.(visible);
      view.setActive?.(active);
      if (focusPending && active && visible) view.focus?.();
    }, () => { if (!signal.aborted) actions.failed(); });
  });

  return {
    root: card.root,
    get title() { return title; },
    get detail() { return detail; },
    get actions() { return shownActions(); },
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
      paintActions();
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
    setPreview(on) { card.root.toggleAttribute("data-preview", on); },
    setMaximised(on) {
      if (card.root.hasAttribute("data-maximised") === on) return;
      card.root.toggleAttribute("data-maximised", on);
      const button = card.header.querySelector<HTMLElement>('[data-action="maximise"]')!;
      button.dataset.tip = on ? "Restore" : "Maximise";
      button.setAttribute("aria-label", button.dataset.tip);
      button.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${on ? ICONS.restore : ICONS.expand}</svg>`;
    },
    dispose() {
      life.abort();
      menu?.close("keyboard");
      pill.dispose();
      for (const edge of edges) edge.dispose();
      mounted?.dispose();
      card.dispose();
    },
  };
}
