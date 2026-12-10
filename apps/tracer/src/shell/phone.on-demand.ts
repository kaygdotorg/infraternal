/** The compact shell's window controls, one-page motion and touch navigation. */
import { KEEP_CLEAR, type AnchoredPopover } from "../../../../packages/ui/src/anchored-popover";
import { createCapsuleTabs, type CapsuleTab, type CapsuleTabs } from "../../../../packages/ui/src/capsule-tabs";
import { ICONS } from "../../../../packages/ui/src/icons";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import { watchScrollFade } from "../../../../packages/ui/src/scroll-fade";
import { createToolbarCapsule, type CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import { lineIcon } from "../canvas/views/icons";
import { bindPhoneSwipes } from "./phone-swipes";
import { shellButton } from "./sidebar";

/** The input source controls whether a frequent action needs an animation. */
type Source = "pointer" | "keyboard";

/** One reachable window in the current arrangement, in phone step order. */
export interface PhoneWindow { readonly id: string; readonly name: string; readonly detail?: string; readonly icon: string }

/** Live inputs and commands owned by the composition root. */
export interface PhoneHost {
  readonly root: HTMLElement;
  sections(): readonly CapsuleTab[];
  activeSection(): string | undefined;
  windows(): readonly PhoneWindow[];
  focused(): string | null;
  shown(): HTMLElement | undefined;
  isTerminal(target: Element): boolean;
  go(section: string, source: Source): void;
  focus(id: string): void;
  step(forward: boolean): boolean;
  close(): void;
  toggleSidebar(): void;
  search(): void;
  sidebarOpen(): boolean;
  back?(): boolean;
  canGoBack?(): boolean;
  quickTerminal?: (() => void) | undefined;
  /** The Quick Terminal's sheet follows a swipe from the right edge. */
  quickPeek?(progress: number): void;
  quickSettle?(open: boolean, velocity: number): void;
  actions?(): readonly CapsuleAction[];
  /** The rows of the window menu, as a desktop window's title pill opens them: the machine pill opens the same menu. */
  menuItems?(): WindowMenuItem[];
  resized?(px: number): void;
}

/** Update after projection or live metadata changes. Dispose before removing the shell. */
export interface PhoneChrome { readonly root: HTMLElement; update(source?: Source): void; dispose(): void }

/** How far down a page goes, in pixels, before the two bottom rows merge into one; a scroll up of {@link EXPAND_RUN} undoes it. */
const COLLAPSE_RUN = 28;
/** The scroll up that brings the second row back: shorter than the way down, so the bar is there when a person reaches for it. */
const EXPAND_RUN = 16;
/** The page must be this far from its top before the rows merge. */
const COLLAPSE_FROM = 56;

/** The page actions that stay in the bar's strip: they change how input works, like a terminal's keyboard button. The rest are in the machine pill's menu (J1751). */
const STRIP_ACTIONS: ReadonlySet<string> = new Set(["all-keys", "controls"]);

/**
 * The page actions that get a round + at the right end of the page bar, next to Close: making a new thing in the window on
 * screen (Secrets: New login in a vault, D495; New vault in the vaults list). A window offers at most one of them. The same
 * action stays in the window's actions, so search still lists it.
 * D487 (one tab bar: the window bar) moves Close into the pill's menu, which leaves this + as the right-most button; the
 * bar is not rebuilt for D487 yet, so it sits at the right end of today's page bar.
 */
const ADD_ACTIONS: ReadonlySet<string> = new Set(["new-login", "new-vault"]);

/** One 44 px button of the dock, wired to its command. */
function dockButton(label: string, icon: string, run: () => void): HTMLButtonElement {
  const button = shellButton(label, icon);
  button.addEventListener("click", run);
  return button;
}

/** Mount the phone bar, with a separate action for Search and a picker for all window names. */
export function mountShellPhone(host: PhoneHost): PhoneChrome {
  const root = document.createElement("div");
  root.className = "sh-dock";
  const accessory = document.createElement("div");
  accessory.className = "sh-float sh-accessory";
  /** The window's name as a pill with its mark: the page bar's and the merged bar's are two of the same. */
  const makePill = (className: string): { button: HTMLButtonElement; mark: HTMLElement; name: HTMLElement } => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = className;
    button.setAttribute("aria-haspopup", "menu");
    button.setAttribute("aria-expanded", "false");
    const mark = document.createElement("span");
    mark.className = "sh-dock-mark";
    mark.setAttribute("aria-hidden", "true");
    const name = document.createElement("span");
    name.className = "sh-dock-name";
    button.append(mark, name);
    return { button, mark, name };
  };
  const main = makePill("sh-dock-pill");
  const merged = makePill("sh-merged-pill");
  const pills = [main, merged];
  const pill = main.button;
  const capsule = createToolbarCapsule("Item actions");
  const previous = dockButton("Previous window", ICONS.previous, () => { host.step(false); });
  const next = dockButton("Next window", ICONS.next, () => { host.step(true); });
  const close = dockButton("Close window", ICONS.close, () => host.close());
  // The page bar (owner, 2026-12-03): the sidebar button and the window's name stay fixed at the left, Close at the right, and every other action
  // of the window sits in ONE strip between them that scrolls sideways (no overflow menu), with a short fade only on the side that has more.
  const quick = dockButton("Quick terminal", ICONS.terminal, () => host.quickTerminal?.());
  quick.hidden = !host.quickTerminal;
  const actionsStrip = document.createElement("div");
  actionsStrip.className = "sh-actions-strip";
  actionsStrip.append(capsule.root, quick, previous, next);
  const stopFade = watchScrollFade(actionsStrip, "x");
  /** The + for the window's add action; it shows only while the page has one, and takes that action's own words as its label. */
  const add = dockButton("New", ICONS.plus, () => {
    const action = (host.actions?.() ?? []).find(({ id }) => ADD_ACTIONS.has(id));
    action?.run(add, add.matches(":focus-visible") ? "keyboard" : "pointer");
  });
  add.hidden = true;
  accessory.append(dockButton("Show sidebar", ICONS.sidebar, () => host.toggleSidebar()), pill, actionsStrip, add, close);
  const row = document.createElement("div");
  row.className = "sh-bar-row";
  const bar = document.createElement("div");
  bar.className = "sh-float sh-tabbar";
  const search = document.createElement("button");
  search.type = "button";
  search.className = "sh-float sh-tab-search";
  search.setAttribute("aria-label", "Search");
  search.innerHTML = lineIcon(ICONS.search);
  row.append(bar, search);
  // The two layers of the one-row bar (shell-workspaces.css, "the one-row bar"): pre-sized and laid out at their places in the tab row, they are shown
  // by opacity and transform only, so the merge never changes a box's size or the dock's height.
  const roundTab = document.createElement("button");
  roundTab.type = "button";
  roundTab.className = "sh-float sh-merge sh-round-tab";
  roundTab.setAttribute("aria-label", "Show all places");
  roundTab.inert = true;
  const mergedBar = document.createElement("div");
  mergedBar.className = "sh-float sh-merge sh-merged-bar";
  mergedBar.inert = true;
  mergedBar.append(merged.button);
  root.append(accessory, row, roundTab, mergedBar);
  // The page bar and the tab bar float over the page: a list or menu opened in a window ends above them and never runs under them.
  for (const floating of [accessory, row, mergedBar]) floating.setAttribute(KEEP_CLEAR, "");

  const events = new AbortController();
  const { signal } = events;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  let tabs: CapsuleTabs | undefined;
  let tabSignature = "";
  let controlSignature = "";
  let openMenu: AnchoredPopover | undefined;
  let opening = false;
  let animation: Animation | undefined;
  let shown: { section: string | undefined; id: string; index: number } | undefined;

  /** Open one shared anchored menu after the pointer or keyboard asks for it. */
  async function menu(anchor: HTMLElement, items: WindowMenuItem[], source: Source, label: string, align: "start" | "end" = "start"): Promise<void> {
    if (opening || !items.length) return;
    if (openMenu) { openMenu.close(source); return; }
    opening = true;
    try {
      const { openWindowMenu } = await import("../../../../packages/ui/src/window-menu.on-demand");
      if (signal.aborted || !anchor.isConnected) return;
      anchor.setAttribute("aria-expanded", "true");
      openMenu = openWindowMenu(host.root, anchor, items, source, () => {
        anchor.setAttribute("aria-expanded", "false");
        openMenu = undefined;
      }, { label, side: "above", align, hug: true, maxWidth: Math.min(360, host.root.clientWidth - 24), className: "sh-phone-window-menu" });
    } finally { opening = false; }
  }

  /** The machine pill opens the window menu, the same one a desktop window's title pill opens: the machine first, then the window's actions. The bar itself holds only ways to move. */
  function windowMenu(event: MouseEvent): void {
    void menu(event.currentTarget as HTMLElement, host.menuItems?.() ?? [], event.detail ? "pointer" : "keyboard", "Window");
  }
  for (const { button } of pills) button.addEventListener("click", windowMenu, { signal });
  search.addEventListener("click", () => host.search(), { signal });
  /** The tab that was open when the press began: a tap on it shows what is under it. */
  let pressed: string | undefined;
  bar.addEventListener("pointerdown", () => { pressed = tabs?.selected; }, { signal, capture: true });
  bar.addEventListener("click", (event) => {
    const tab = event.target instanceof Element ? event.target.closest<HTMLElement>("[data-tab]") : null;
    if (!tab || !event.detail || tab.dataset.tab !== pressed) return;
    if (tab.dataset.tab === "settings") host.go("settings", "pointer");
    else host.toggleSidebar();
  }, { signal });

  /** The strip holds ways to move and the input-mode toggles; with one window there is nowhere to step to, so the step buttons leave rather than sit greyed. */
  function syncControls(item: PhoneWindow, index: number, count: number): void {
    previous.hidden = next.hidden = count < 2;
    previous.disabled = index <= 0;
    next.disabled = index + 1 >= count;
    const actions = host.actions?.() ?? [];
    const key = JSON.stringify([item.id, actions.map(({ id, label, pressed: on }) => [id, label, on])]);
    if (key === controlSignature) return;
    controlSignature = key;
    capsule.set(actions.filter(({ id }) => STRIP_ACTIONS.has(id)));
    const adder = actions.find(({ id }) => ADD_ACTIONS.has(id));
    add.hidden = !adder;
    if (adder) { add.setAttribute("aria-label", adder.label); add.dataset.tip = adder.label; add.dataset.action = adder.id; }
  }

  /** Only top-level places are in the bar, with Settings always last when available. */
  function syncTabs(section: string | undefined, source: Source): void {
    const all = host.sections();
    const list = [...all.filter(({ id }) => id !== "settings").slice(0, 4), ...all.filter(({ id }) => id === "settings")];
    const selected = list.some(({ id }) => id === section) ? section! : "";
    const next = JSON.stringify(list.map(({ id, label, icon }) => [id, label, icon]));
    if (next !== tabSignature) {
      tabs?.dispose();
      tabs = list.length ? createCapsuleTabs(list, selected, (id, input) => host.go(id, input), "Places", true) : undefined;
      if (tabs) {
        for (const button of tabs.root.querySelectorAll<HTMLButtonElement>("[data-tab]")) button.dataset.tip = button.getAttribute("aria-label") ?? "";
        bar.replaceChildren(tabs.root);
      }
      bar.hidden = !tabs;
      tabSignature = next;
    }
    // Another place means a new page: the bar opens again.
    if (tabs && tabs.selected !== selected) { tabs.select(selected, source === "keyboard"); setCollapsed(false); }
  }

  /** Present a page change as a short compositor animation, after focus already changed. */
  function movePage(next: { section: string | undefined; id: string; index: number }, source: Source): void {
    const previous = shown;
    shown = next;
    if (!previous || previous.id === next.id) return;
    animation?.cancel();
    if (source === "keyboard" || !root.offsetHeight) return;
    // Transform only (J1751, owner: "a middle state where i can see the background without blur"): an ancestor with an opacity below 1 is a
    // backdrop root, so for as long as it fades the blur layers inside the window have nothing to blur. A change of place rises a few pixels
    // instead; with reduced motion a change is instant.
    if (reduced.matches) return;
    const rise = previous.section !== next.section;
    const frames = rise ? [{ transform: "translateY(0.5rem)" }, { transform: "none" }]
      : [{ transform: `translateX(${next.index > previous.index ? 100 : -30}%)` }, { transform: "none" }];
    animation = host.shown()?.animate(frames, { duration: rise ? 180 : 280, easing: EASE_OUT });
  }

  /** Respond to changes in layout, focus or window metadata. */
  function update(source: Source = "pointer"): void {
    const section = host.activeSection();
    syncTabs(section, source);
    const windows = host.windows();
    const index = windows.findIndex(({ id }) => id === host.focused());
    const item = windows[index];
    accessory.hidden = !item;
    if (!item) { animation?.cancel(); shown = undefined; return; }
    for (const { button, mark, name } of pills) {
      if (name.textContent !== item.name) name.textContent = item.name;
      if (mark.dataset.icon !== item.icon) { mark.dataset.icon = item.icon; mark.innerHTML = item.icon.startsWith("<svg") ? item.icon : lineIcon(item.icon); }
      button.setAttribute("aria-label", `${item.name}, window ${index + 1} of ${windows.length}`);
    }
    syncControls(item, index, windows.length);
    if (collapsed && !mergeable()) setCollapsed(false);
    movePage({ section, id: item.id, index }, source);
  }

  // ---- the one-row bar (owner, 2026-12-03) ------------------------------------------------------------------------------
  // On a scroll down the page bar and the tab bar's row become ONE row: the open tab as a round button, the page bar in the middle, Search as a
  // round button. A scroll up, the top of the page, a tap on the round tab or another place brings the second row back. The morph is a CSS
  // transition of transform and opacity on four pre-sized layers (`data-collapsed`); this code only decides WHEN, from the direction of the scroll,
  // with a hysteresis so a jitter does not flicker it. It writes one attribute per change and puts the open tab's icon in the round tab once, before
  // the morph starts. It runs on passive scroll events and does nothing at rest: no timer, no frame loop, no measuring.
  let collapsed = false;
  /** Whether the bar may merge now: the page bar is showing. */
  const mergeable = (): boolean => !accessory.hidden;
  function setCollapsed(on: boolean): void {
    if (on === collapsed || (on && !mergeable())) return;
    if (on) {
      const icon = tabs?.root.querySelector('[aria-selected="true"] svg');
      roundTab.innerHTML = icon ? icon.outerHTML : "";
    }
    collapsed = on;
    root.toggleAttribute("data-collapsed", on);
    // What is out of sight cannot be reached by keyboard or by assistive technology either.
    bar.inert = accessory.inert = on;
    roundTab.inert = mergedBar.inert = !on;
  }
  /** The last place of each scrolled box, and the travel since the direction last changed. */
  const seen = new WeakMap<object, number>();
  let run = 0;
  document.addEventListener("scroll", (event) => {
    const target = event.target;
    const box = target instanceof Document ? target.scrollingElement : target instanceof Element ? target : null;
    if (!box || root.contains(box) || !(box === document.scrollingElement || box.matches(".sh-content, .sh-live-body"))) return;
    // A rubber band shows as an offset below 0 or above the maximum: it is no direction, and it is not remembered either (the way back from the
    // band would read as a scroll up and flip the bar).
    const max = box.scrollHeight - box.clientHeight;
    if (box.scrollTop < 0 || box.scrollTop > max) return;
    const y = box.scrollTop;
    const dy = y - (seen.get(box) ?? y);
    seen.set(box, y);
    if (!mergeable()) { if (collapsed) setCollapsed(false); return; }
    if (y <= 8) { run = 0; setCollapsed(false); return; }
    if (!dy) return;
    run = Math.sign(run) === Math.sign(dy) ? run + dy : dy;
    if (run >= COLLAPSE_RUN && y > COLLAPSE_FROM) setCollapsed(true);
    else if (run <= -EXPAND_RUN) setCollapsed(false);
  }, { capture: true, passive: true, signal });
  // A tap on the round tab opens the bar again and goes no further: the first tap is the way back, not a choice of place.
  roundTab.addEventListener("click", () => setCollapsed(false), { signal });

  const stopSwipe = bindPhoneSwipes(host, () => root.offsetHeight > 0, reduced, () => animation?.cancel());
  const measure = host.resized ? new ResizeObserver(([entry]) => {
    if (entry) host.resized?.(root.offsetHeight);
  }) : undefined;
  measure?.observe(root);
  return { root, update, dispose() {
    events.abort();
    stopSwipe();
    animation?.cancel();
    openMenu?.close();
    tabs?.dispose();
    stopFade();
    measure?.disconnect();
    root.remove();
  } };
}
