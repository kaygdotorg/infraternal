/** The compact shell's window controls, one-page motion and touch navigation. */
import type { AnchoredPopover } from "../../../../packages/ui/src/anchored-popover";
import { createCapsuleTabs, type CapsuleTab, type CapsuleTabs } from "../../../../packages/ui/src/capsule-tabs";
import { ICONS } from "../../../../packages/ui/src/icons";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import { createToolbarCapsule, type CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import { bindPhoneSwipes } from "./phone-swipes";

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
  actions?(): readonly CapsuleAction[];
  resized?(px: number): void;
}

/** Update after projection or live metadata changes. Dispose before removing the shell. */
export interface PhoneChrome { readonly root: HTMLElement; update(source?: Source): void; dispose(): void }

/** The shared menu marks the currently visible window with this check. */
const CHECK = '<path d="m5 12.5 4.5 4.5L19 7.5"/>';

/** Mount the phone bar, with a separate action for Search and a picker for all window names. */
export function mountShellPhone(host: PhoneHost): PhoneChrome {
  const root = document.createElement("div");
  root.className = "sh-dock";
  const accessory = document.createElement("div");
  accessory.className = "sh-float sh-accessory";
  const pill = document.createElement("button");
  pill.type = "button";
  pill.className = "ui-window-pill sh-dock-pill";
  pill.setAttribute("aria-haspopup", "menu");
  pill.setAttribute("aria-expanded", "false");
  const name = document.createElement("span");
  name.className = "sh-dock-name";
  pill.append(name);
  const sidebar = createToolbarCapsule("Sidebar", [{ id: "sidebar", label: "Show sidebar", icon: ICONS.sidebar, run: () => host.toggleSidebar() }]);
  const actions = createToolbarCapsule("Window actions");
  accessory.append(sidebar.root, pill, actions.root);
  const row = document.createElement("div");
  row.className = "sh-bar-row";
  const bar = document.createElement("div");
  bar.className = "sh-float sh-tabbar";
  const search = createToolbarCapsule("Search", [{ id: "search", label: "Search", icon: ICONS.search, run: () => host.search() }]);
  search.root.classList.add("sh-float", "sh-tab-search");
  row.append(bar, search.root);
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
  async function menu(anchor: HTMLElement, items: WindowMenuItem[], source: Source, label: string): Promise<void> {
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
      }, { label, side: "above", align: "start", maxWidth: Math.min(360, host.root.clientWidth - 24), className: "sh-phone-window-menu" });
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

  /** At narrow widths the toolbar leaves the window name room and keeps every action in the menu. */
  function syncControls(item: PhoneWindow, index: number, count: number): void {
    const itemActions = host.actions?.() ?? [];
    const next = JSON.stringify([item.id, index, count, itemActions.map(({ id, label, pressed }) => [id, label, pressed]), Boolean(host.quickTerminal)]);
    if (next === controlSignature) return;
    controlSignature = next;
    const controls: CapsuleAction[] = [];
    if (index > 0) controls.push({ id: "previous", label: "Previous window", icon: ICONS.previous, run: () => host.step(false) });
    if (index + 1 < count) controls.push({ id: "next", label: "Next window", icon: ICONS.next, run: () => host.step(true) });
    controls.push({ id: "close", label: "Close window", icon: ICONS.close, run: () => host.close() });
    if (itemActions.length || host.quickTerminal) controls.unshift({
      id: "more", label: "Item actions", icon: ICONS.more, run: (anchor, source) => {
        const items: WindowMenuItem[] = (host.actions?.() ?? []).map((action) => ({
          id: action.id, label: action.label, icon: action.icon,
          ...(action.danger ? { danger: true } : {}), run: () => action.run(anchor, source),
        }));
        if (host.quickTerminal) items.push({ id: "quick-terminal", label: "Quick terminal", icon: ICONS.terminal, run: host.quickTerminal });
        void menu(anchor, items, source, "Item actions");
      },
    });
    actions.set(controls);
    actions.root.querySelector('[data-action="more"]')?.setAttribute("aria-haspopup", "menu");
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
    if (name.textContent !== item.name) name.textContent = item.name;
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
