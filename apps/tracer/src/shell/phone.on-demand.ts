/** The compact shell's window controls, one-page motion and touch navigation. */
import { KEEP_CLEAR, type AnchoredPopover } from "../../../../packages/ui/src/anchored-popover";
import type { CapsuleTab } from "../../../../packages/ui/src/capsule-tabs";
import { ICONS } from "../../../../packages/ui/src/icons";
import { EASE_OUT } from "../../../../packages/ui/src/motion";
import { watchScrollFade } from "../../../../packages/ui/src/scroll-fade";
import { createToolbarCapsule, type CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import { lineIcon } from "../canvas/views/icons";
import { bindPhoneSwipes } from "./phone-swipes";
import { shellButton } from "./sidebar";

/** The sidebar's slide-over ships in this chunk with the bar that opens it; the product shell mounts it in phone layout. */
export { mountSlideOver } from "./phone-slide-over";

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
  focus(id: string): void;
  step(forward: boolean): boolean;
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
  /** The rows of the window menu, as a desktop window's title pill opens them: the window pill opens the same menu. */
  menuItems?(): WindowMenuItem[];
  resized?(px: number): void;
}

/** Update after projection or live metadata changes. Dispose before removing the shell. */
export interface PhoneChrome { readonly root: HTMLElement; update(source?: Source): void; dispose(): void }

/** The page actions that stay in the bar's strip: they change how input works, like a terminal's keyboard button. The rest are in the window pill's menu (J1751). */
const STRIP_ACTIONS: ReadonlySet<string> = new Set(["all-keys", "controls"]);

/**
 * The page actions that get a round + at the right end of the page bar, next to Close: making a new thing in the window on
 * screen (Secrets: New login in a vault, D495; New vault in the vaults list). A window offers at most one of them. The same
 * action stays in the window's actions, so search still lists it.
 * D487 (one tab bar: the window bar) moved Close into the pill's menu, so this + is the window bar's right-most button.
 */
const ADD_ACTIONS: ReadonlySet<string> = new Set(["new-login", "new-vault"]);

/** One 44 px button of the dock, wired to its command. */
function dockButton(label: string, icon: string, run: () => void): HTMLButtonElement {
  const button = shellButton(label, icon);
  button.addEventListener("click", run);
  return button;
}

/**
 * Mount the phone's one bar (D487, #691): `[section button] [the window bar] [Search]` in one row at the bottom of the page.
 * - The round **section button** at the left shows the open section's icon and opens the sidebar, which lists every section and the
 *   Inbox (D459); on a phone the sidebar is a slide-over (`phone-slide-over.ts`). Its name is the desktop toggle's, "Show sidebar".
 * - The **window bar** in the middle is the window pill (its menu holds the window's actions, Close among them), then the strip of ways
 *   to move and input toggles, then the window's add action when it has one.
 * - **Search** is the round button at the right.
 * With the keyboard up (D447) the two round buttons step out and the window bar sits on the keyboard (shell.css).
 */
export function mountShellPhone(host: PhoneHost): PhoneChrome {
  const root = document.createElement("div");
  root.className = "sh-dock";
  const accessory = document.createElement("div");
  accessory.className = "sh-float sh-accessory";
  /** The window's name as a pill with its mark; a tap opens the window menu. */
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
  const previous = dockButton("Previous window", ICONS.previous, () => { host.step(false); });
  const next = dockButton("Next window", ICONS.next, () => { host.step(true); });
  // The strip (owner, 2026-12-03): the window's ways to move and its input toggles, in ONE strip after the pill that scrolls sideways
  // (no overflow menu), with a short fade only on the side that has more.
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
  accessory.append(pill, actionsStrip, add);
  /** A round button of the bar's row, the size of Search. */
  const roundButton = (label: string, className: string, run: () => void): HTMLButtonElement => {
    const button = document.createElement("button");
    button.type = "button";
    button.className = `sh-float sh-tab-search ${className}`;
    button.setAttribute("aria-label", label);
    button.dataset.tip = label;
    button.addEventListener("click", run);
    return button;
  };
  const sectionButton = roundButton("Show sidebar", "sh-section-button", () => host.toggleSidebar());
  sectionButton.innerHTML = lineIcon(ICONS.sidebar);
  const search = roundButton("Search", "sh-search-button", () => host.search());
  search.innerHTML = lineIcon(ICONS.search);
  const row = document.createElement("div");
  row.className = "sh-bar-row";
  row.append(sectionButton, accessory, search);
  root.append(row);
  // The bar floats over the page: a list or menu opened in a window ends above it and never runs under it.
  row.setAttribute(KEEP_CLEAR, "");

  const events = new AbortController();
  const { signal } = events;
  const reduced = matchMedia("(prefers-reduced-motion: reduce)");
  /** The open section's icon in the section button, so it is written only when it changes. */
  let sectionIcon: string | undefined;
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

  /** The window pill opens the window menu, the same one a desktop window's title pill opens: the host first, then the window's actions. The bar itself holds only ways to move. */
  function windowMenu(event: MouseEvent): void {
    void menu(event.currentTarget as HTMLElement, host.menuItems?.() ?? [], event.detail ? "pointer" : "keyboard", "Window");
  }
  pill.addEventListener("click", windowMenu, { signal });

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

  /** The section button shows the open section's icon (the sidebar's icon when no section is open), written only when it changes. */
  function syncSection(id: string | undefined): void {
    const icon = host.sections().find((item) => item.id === id)?.icon ?? "";
    if (icon === sectionIcon) return;
    sectionIcon = icon;
    sectionButton.innerHTML = icon ? `<svg viewBox="0 0 24 24" aria-hidden="true">${icon}</svg>` : lineIcon(ICONS.sidebar);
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
    syncSection(section);
    const windows = host.windows();
    const index = windows.findIndex(({ id }) => id === host.focused());
    const item = windows[index];
    accessory.hidden = !item;
    if (!item) { animation?.cancel(); shown = undefined; return; }
    if (name.textContent !== item.name) name.textContent = item.name;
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
    stopFade();
    measure?.disconnect();
    root.remove();
  } };
}
