/** The compact shell's window controls, one-page motion and touch navigation. */
import type { AnchoredPopover } from "../../../../packages/ui/src/anchored-popover";
import { createCapsuleTabs, type CapsuleTab, type CapsuleTabs } from "../../../../packages/ui/src/capsule-tabs";
import { ICONS } from "../../../../packages/ui/src/icons";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import { createToolbarCapsule, type CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import { lineIcon } from "../canvas/views/icons";
import { bindPhoneSwipes } from "./phone-swipes";
import { shellButton } from "./sidebar";

/** The input source controls whether a frequent action needs an animation. */
type Source = "pointer" | "keyboard";

/** One reachable window in the current arrangement, in phone step order. */
export interface PhoneWindow { readonly id: string; readonly name: string; readonly detail?: string; readonly passed?: string; readonly icon: string }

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
  resized?(px: number): void;
}

/** Update after projection or live metadata changes. Dispose before removing the shell. */
export interface PhoneChrome { readonly root: HTMLElement; update(source?: Source): void; dispose(): void }

/** The shared menu marks the currently visible window with this check. */
const CHECK = '<path d="m5 12.5 4.5 4.5L19 7.5"/>';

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
  const pill = document.createElement("button");
  pill.type = "button";
  pill.className = "sh-dock-pill";
  pill.setAttribute("aria-haspopup", "menu");
  pill.setAttribute("aria-expanded", "false");
  const mark = document.createElement("span");
  mark.className = "sh-dock-mark";
  mark.setAttribute("aria-hidden", "true");
  const name = document.createElement("span");
  name.className = "sh-dock-name";
  pill.append(mark, name);
  const capsule = createToolbarCapsule("Item actions");
  const more = shellButton("Item actions", ICONS.more);
  more.setAttribute("aria-haspopup", "menu");
  more.setAttribute("aria-expanded", "false");
  const previous = dockButton("Previous window", ICONS.previous, () => { host.step(false); });
  const next = dockButton("Next window", ICONS.next, () => { host.step(true); });
  const close = dockButton("Close window", ICONS.close, () => host.close());
  accessory.append(dockButton("Show sidebar", ICONS.sidebar, () => host.toggleSidebar()), pill, capsule.root, more, previous, next, close);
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
  root.append(accessory, row);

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

  /** The window picker provides a reachable route to every window at every width. */
  function windowMenu(event: MouseEvent): void {
    const focused = host.focused();
    void menu(pill, host.windows().map((window) => ({
      id: window.id, label: window.detail ? `${window.name} → ${window.detail}` : window.name,
      icon: window.id === focused ? CHECK : window.icon, run: () => host.focus(window.id),
    })), event.detail ? "pointer" : "keyboard", "Windows");
  }
  pill.addEventListener("click", windowMenu, { signal });
  search.addEventListener("click", () => host.search(), { signal });
  more.addEventListener("click", (event) => {
    const source = event.detail ? "pointer" : "keyboard";
    const items: WindowMenuItem[] = (host.actions?.() ?? []).map((action) => ({
      id: action.id, label: action.label, icon: action.icon,
      ...(action.danger ? { danger: true } : {}), run: () => action.run(more, source),
    }));
    if (host.quickTerminal) items.push({ id: "quick-terminal", label: "Quick terminal", icon: ICONS.terminal, run: host.quickTerminal });
    void menu(more, items, source, "Item actions", "end");
  }, { signal });
  /** The tab that was open when the press began: a tap on it shows what is under it. */
  let pressed: string | undefined;
  bar.addEventListener("pointerdown", () => { pressed = tabs?.selected; }, { signal, capture: true });
  bar.addEventListener("click", (event) => {
    const tab = event.target instanceof Element ? event.target.closest<HTMLElement>("[data-tab]") : null;
    if (!tab || !event.detail || tab.dataset.tab !== pressed) return;
    if (tab.dataset.tab === "settings") host.go("settings", "pointer");
    else host.toggleSidebar();
  }, { signal });

  /** One item action stands alone; several fold into one button, so the window's name keeps its room. */
  function syncControls(item: PhoneWindow, index: number, count: number): void {
    // With one window there is nowhere to step to: the buttons leave rather than sit greyed.
    previous.hidden = next.hidden = count < 2;
    previous.disabled = index <= 0;
    next.disabled = index + 1 >= count;
    const actions = host.actions?.() ?? [];
    more.hidden = actions.length + (host.quickTerminal ? 1 : 0) < 2;
    const key = JSON.stringify([item.id, actions.map(({ id, label, pressed: on }) => [id, label, on])]);
    if (key === controlSignature) return;
    controlSignature = key;
    capsule.set(actions.length > 1 ? [] : [...actions]);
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
    if (tabs && tabs.selected !== selected) tabs.select(selected, source === "keyboard");
  }

  /** Present a page change as a short compositor animation, after focus already changed. */
  function movePage(next: { section: string | undefined; id: string; index: number }, source: Source): void {
    const previous = shown;
    shown = next;
    if (!previous || previous.id === next.id) return;
    animation?.cancel();
    if (source === "keyboard" || !root.offsetHeight) return;
    const fade = reduced.matches || previous.section !== next.section;
    const frames = fade ? [{ opacity: 0 }, { opacity: 1 }]
      : [{ transform: `translateX(${next.index > previous.index ? 100 : -30}%)` }, { transform: "none" }];
    animation = host.shown()?.animate(frames, { duration: fade ? 180 : 280, easing: EASE_OUT });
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
    // The phone has no header pill, so this one takes the heading that has scrolled past.
    const shownName = item.passed ?? item.name;
    if (name.textContent !== shownName) name.textContent = shownName;
    if (mark.dataset.icon !== item.icon) { mark.dataset.icon = item.icon; mark.innerHTML = item.icon.startsWith("<svg") ? item.icon : lineIcon(item.icon); }
    pill.setAttribute("aria-label", `${item.name}, window ${index + 1} of ${windows.length}`);
    syncControls(item, index, windows.length);
    movePage({ section, id: item.id, index }, source);
  }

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
    measure?.disconnect();
    root.remove();
  } };
}
