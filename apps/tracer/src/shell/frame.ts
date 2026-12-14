// SPDX-License-Identifier: AGPL-3.0-only
/** Owns one keyed window's frame, content lifetime and shared header actions. */
import type { AnchoredPopover } from "../../../../packages/ui/src/anchored-popover";
import { UI_SIZE_EVENT } from "../../../../packages/ui/src/ui-scale";
import { attachEdges, updateEdges } from "../../../../packages/ui/src/edge";
import { setHeading, stickyOf, STICKY_MAX } from "../../../../packages/ui/src/heading";
import { ICONS } from "../../../../packages/ui/src/icons";
import type { RowAction } from "../../../../packages/ui/src/row-menu";
import { createToolbarCapsule, type CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import { createWindowCard } from "../../../../packages/ui/src/window-card";
import { controlHasEffect, type ControlContext } from "../../../../packages/ui/src/window-controls";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import { sameTarget } from "./layout-model";
import type { MountedView, ViewContext, WindowDefinition, WindowTarget } from "./registry";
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
  /** The window menu's rows, as the title pill opens them; a phone's machine pill opens the same list. */
  menuItems(): WindowMenuItem[];
  focus(): void;
  capture(active: boolean): void;
  present(active: boolean, visible: boolean): void;
  /** Marks a window that is only looked at: its title is in italics and the header says what keeps it. */
  setPreview(on: boolean): void;
  /** Shows whether the window covers the app: the maximise button then restores it. */
  setMaximised(on: boolean): void;
  /** Hides the header controls that would do nothing in this situation, by the one rule in `window-controls.ts`. */
  setControls(context: ControlContext): void;
  /** Tells a list its choice and whether it is open beside it (see `MountedView.setChosen`); held until the view mounts. */
  choose(target: WindowTarget | undefined, open: boolean): void;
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
  /** Writes a page heading with the short words a phone's sticky row shows for it (the shared heading: no long words in the bar). */
  const writeHeading = (words: string): void => setHeading(heading, { text: words, sticky: words.slice(0, STICKY_MAX).trim() });
  writeHeading(definition.title);
  // The page shell: every page that is read, lists included, shows this one heading at the one shared place (TASTE "One page
  // shell", 2026-12-09). Only a document draws its own, and a terminal or a shared screen keeps it for assistive technology.
  heading.hidden = definition.ownHeading === true;
  const body = document.createElement("div");
  body.className = definition.interactive ? "sh-live-body" : "sh-content";
  body.tabIndex = definition.interactive ? -1 : 0;
  card.root.toggleAttribute("data-interactive", Boolean(definition.interactive));
  page.append(heading, body);
  // A phone has no header pill. A page's heading collapses into ONE sticky row at the top: the blur band and the words are children of a
  // single element exactly as tall as the header, so they move together; the words are above the band, sharp (owner, 2026-12-03). The row
  // takes no touches of its own: the top edge's shield under it does, so a drag on it is a native scroll and a tap is the tap-to-top.
  // It is a sibling of the scroller, not a child: the scroller's mask would hide a child that stands where its rows fade.
  // Only a page with a heading of its own has one; the style sheet shows it on a phone and nowhere else.
  const compact = document.createElement("button");
  compact.className = "sh-compact-title";
  compact.type = "button";
  compact.tabIndex = -1;
  compact.setAttribute("aria-label", "Scroll to the top");
  const band = document.createElement("span");
  // The band borrows the shared edge's layers and look (`ui-edge`) but not its `data-side` or `data-on`: it is always drawn, and its layers
  // fade in by the scroll position instead (shell.css).
  band.className = "ui-edge sh-compact-band";
  band.setAttribute("aria-hidden", "true");
  band.append(document.createElement("i"), document.createElement("i"), document.createElement("i"));
  const compactWords = document.createElement("span");
  compactWords.className = "sh-compact-text";
  compact.append(band, compactWords);
  const hasCompact = !definition.interactive;
  if (hasCompact) page.append(compact);
  card.body.append(page);
  // Content passes under the header and the title, and on a phone under the bars, through the shared progressive blur.
  // A terminal has no edge: its first line starts under the header and what scrolls away is clipped there.
  const rem = (name: string): number => Number.parseFloat(getComputedStyle(body).getPropertyValue(name)) * Number.parseFloat(getComputedStyle(document.documentElement).fontSize) || 0;
  const run = (): number => rem("--sh-edge-run");
  /** How much of the end something covers: the end padding, when that is more than the page's own inset. */
  const under = (): number => { const end = Number.parseFloat(getComputedStyle(body).paddingBottom) || 0; return end > rem("--sh-inset") + 1 ? end : 0; };
  /** Where the header ends, from the page's top: zero on a phone, whose windows have no header. */
  const headEnd = (): number => card.header.getClientRects().length ? Math.max(0, card.header.getBoundingClientRect().bottom - body.getBoundingClientRect().top) : 0;
  /** On a phone the sticky row is the header: its height, from the page's top edge to its lower edge. Zero where the row is not shown. */
  const rowHeight = (): number => compact.getClientRects().length ? compact.getBoundingClientRect().height : 0;
  /**
   * On a desktop, where the top band ends, from the page's top: `--sh-band-gap` under the em box of the words in the pill. The words (the
   * pill's name, or the heading standing in its place) are centred on the pill and drawn at the H1's size, so the em box ends half that
   * size under the pill's middle. The band used to run one whole edge run (48 px) past the header and reached the next row (kayg,
   * 2026-12-10, #839). Without a pill on screen it falls back to the header's end.
   */
  const desktopBand = (): number => {
    if (!card.pill.getClientRects().length) return headEnd();
    const pillBox = card.pill.getBoundingClientRect();
    const words = Number.parseFloat(getComputedStyle(heading).fontSize) || 0;
    return Math.max(0, pillBox.top + pillBox.height / 2 - body.getBoundingClientRect().top + words / 2 + rem("--sh-band-gap"));
  };
  // Both edges are laid, then measured together and written together: one layout for the pair (#1031).
  const edges = definition.interactive ? [] : attachEdges([
    // Short and soft (D432). No mask hides the rows under the header (owner, 2026-12-04), so the band starts at the page's top and covers
    // the words in the header row, the pill or the heading in its place, and ends a short gap under them (`desktopBand`, #839). Its ramp
    // is the sticky band's own (shell.css). A band that started at the header's lower end left the rows behind the heading sharp and
    // blurred a strip under it instead (PRODBUG-1220, #691). On a phone this edge is not drawn (the sticky row's band is the blur); its
    // size is the row's, so the tap-to-top shield covers the row, and the rows fade over the usual length below it where blur is off.
    [body, { side: "top", shield: true, run: () => rowHeight() ? rowHeight() / 1.7 : run(), size: () => rowHeight() || desktopBand(), fade: () => rowHeight() ? run() : 0 }],
    // A phone has none under its bars (owner, 2026-12-03): the bars' own glass is what the page scrolls under there.
    [body, { side: "bottom", shield: true, run, size: () => { if (card.root.closest(".sh-root[data-phone]")) return 0; const covered = under(); return covered ? covered + run() : 0; } }],
  ]);
  stage.addEventListener("sh:edges", () => updateEdges(edges), { signal });
  // A tap on the band (the top edge's shield, over the sticky row) scrolls the page to its top, as on iOS.
  page.addEventListener("click", (event) => {
    const hit = event.target instanceof Element ? event.target.closest('.ui-edge-shield[data-side="top"]') : null;
    if (hit && compact.hasAttribute("data-on")) body.scrollTo({ top: 0, behavior: matchMedia("(prefers-reduced-motion: reduce)").matches ? "instant" : "smooth" });
  }, { signal });

  // An information page has its large heading under the pill at the top (D432). It scrolls up with the content, and once it
  // is under the header it stands in the pill's place, then each group heading that passes; only the top brings the pill
  // back. Transform and opacity only, and nothing runs at rest.
  let passed: string | undefined;
  /** The heading whose words stand in the pill's place. It is not drawn meanwhile, so the words are on screen once. */
  let handed: HTMLElement | undefined;
  /** The gap under the heading in pixels, read once per UI size: a style read in each scroll event costs a frame. */
  let contentGap: number | undefined;
  /** Whether the browser moves the heading by the scroll position itself (CSS scroll timelines, shell.css): then no script writes it. */
  const TIMELINES = typeof CSS !== "undefined" && CSS.supports("animation-timeline: scroll()");
  /** The length of the hand-off last written to the page, so that an unchanged one is not written again. */
  let lastTravel = 0;
  window.addEventListener(UI_SIZE_EVENT, () => { contentGap = undefined; }, { signal });
  /** Moves the heading with the content and says which heading has gone under the header. Reads come before writes. */
  const followHeading = (): void => {
    const scrolled = body.scrollTop;
    const height = heading.offsetHeight;
    const travel = Math.max(1, height + (contentGap ??= rem("--sh-gap-lead")));
    const part = Math.min(1, scrolled / travel);
    const row = compact.getClientRects().length ? compact.getBoundingClientRect().bottom : undefined;
    if (row !== undefined) {
      // A phone: the sticky row is the header. Its words are the short sticky words of the last group whose top has passed its lower edge, or the
      // page heading's before any has. The page heading's own hand-off is scroll-linked (shell.css), so this code only writes the length of that
      // hand-off when it changes, the words when they change and one flag for the tap. Nothing is written on every scroll event.
      if (TIMELINES) { if (lastTravel !== travel) { lastTravel = travel; page.style.setProperty("--sh-travel", `${travel}px`); } }
      else page.style.setProperty("--handoff", String(part));
      let words = stickyOf(heading);
      let owner: HTMLElement | undefined;
      if (scrolled > 8) {
        for (const group of body.querySelectorAll<HTMLElement>(".sh-group > h2, .ui-ts-title, h2.ui-kv-group, .doc h1, .doc-body > h2")) {
          if (!group.getClientRects().length) continue;
          if (group.getBoundingClientRect().top <= row + 2) { words = stickyOf(group); owner = group; } else break;
        }
      }
      if (handed !== owner) { handed?.removeAttribute("data-handed"); owner?.setAttribute("data-handed", ""); handed = owner; }
      if (compactWords.textContent !== words) compactWords.textContent = words;
      compact.toggleAttribute("data-on", scrolled > 8);
      return;
    }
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
  if (!definition.interactive) body.addEventListener("scroll", followHeading, { passive: true, signal });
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
  /** The list's choice and whether it is open, as last told, so a view that mounts later still gets them. */
  let chosen: WindowTarget | undefined;
  let chosenOpen = false;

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

  /** The window menu's rows: the keys switch where the view takes every key, then the window's own actions. One list for a desktop title pill and a phone's machine pill. */
  const menuItems = (): WindowMenuItem[] => {
    const items: WindowMenuItem[] = actions.actionMenu().map((action) => ({ ...action, run: () => action.run(card.pill) }));
    if (mounted?.setCapture) items.unshift({
      id: "capture",
      label: capture ? "Release keys" : context.target.section === "console" ? "Send all keys to the terminal" : "Send all keys to this window",
      icon: ICONS.terminal,
      run: () => context.setCapture(!capture),
    });
    return items;
  };

  /** Shows the title's actions at the same anchor for pointer and keyboard. */
  const openMenu = (event: MouseEvent): void => {
    if (menu) { menu.close(); return; }
    if (menuLoading) return;
    const source = event.detail === 0 ? "keyboard" : "pointer";
    menuLoading = true;
    void import("../../../../packages/ui/src/window-menu.on-demand").then(({ openWindowMenu }) => {
      if (signal.aborted || card.root.hidden) return;
      menu = openWindowMenu(stage, card.pill, menuItems(), source, () => { menu = undefined; }, { align: "start", withinWindow: false, hug: true, maxWidth: Math.max(240, stage.clientWidth - 24) });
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
      if (ownTitle) writeHeading(session ?? next);
      actions.metadataChanged();
    },
    setPageHeading(next) { ownTitle = false; writeHeading(next); },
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
      view.setChosen?.(chosen, chosenOpen);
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
    menuItems,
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
    choose(target, open) {
      if (open === chosenOpen && (target === chosen || (target && chosen && sameTarget(target, chosen)))) return;
      chosen = target;
      chosenOpen = open;
      mounted?.setChosen?.(target, open);
    },
    setMaximised(on) {
      if (card.root.hasAttribute("data-maximised") === on) return;
      card.root.toggleAttribute("data-maximised", on);
      const button = card.header.querySelector<HTMLElement>('[data-action="maximise"]')!;
      button.dataset.tip = on ? "Restore" : "Maximise";
      button.setAttribute("aria-label", button.dataset.tip);
      button.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${on ? ICONS.restore : ICONS.expand}</svg>`;
    },
    setControls(controls) {
      for (const id of ["maximise", "split-right", "split-down", "close"]) card.setActionAvailable(id, controlHasEffect(id, controls));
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
