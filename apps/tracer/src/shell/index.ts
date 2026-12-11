// SPDX-License-Identifier: AGPL-3.0-only
/** Reconciles registered live views into the signed-in shell. */
import type { CapsuleTab } from "../../../../packages/ui/src/capsule-tabs";
import type { CapsuleAction } from "../../../../packages/ui/src/toolbar-capsule";
import { createButton } from "../../../../packages/ui/src/button-label";
import type { BranchLeaf, BranchSection } from "../../../../packages/ui/src/branched";
import type { RowAction } from "../../../../packages/ui/src/row-menu";
import type { WindowMenuItem } from "../../../../packages/ui/src/window-menu.on-demand";
import { writeClipboard } from "../../../../packages/ui/src/copy-feedback";
import { ICONS } from "../../../../packages/ui/src/icons";
import { triggeredByKeyboard } from "../../../../packages/ui/src/input-source";
import { controlHasEffect, type ControlContext } from "../../../../packages/ui/src/window-controls";
import { ICON, lineIcon, viewIcon } from "../canvas/views/icons";
import type { CoreScreen } from "../core-screen";
import { createWindowFrame, type WindowFrame } from "./frame";
import { bindShellKeys, type Direction } from "./shell-keys";
import { attachPaletteEdges } from "./palette-edges";
import { arrangeActions, neighbour } from "./window-arrange";
import { followPaletteViewport, keyboardUp } from "./palette-viewport";
import type { ShellDestination, ShellLayout, ShellPlace, ShellWindow } from "./layout";
import type { WindowPlacement, WindowRegistry, WindowTarget } from "./registry";
import { formatAddress, listAddress, parseAddress, type ShellAddress } from "./route";
import { createShellSidebar, type RowSource } from "./sidebar";
import type { ShellStrip } from "./window-strip.on-demand";

/** A registered entry displayed in navigation and Search. */
export interface NavigationTarget {
  readonly target: WindowTarget;
  readonly label: string;
  readonly icon?: string;
  /** The row's own words in the sidebar, where its group already says the rest. */
  readonly name?: string;
  /**
   * The caption the row belongs under: a host above its sessions. Rows of one group follow each other. A tap on the caption folds
   * its rows (owner, 2026-12-08: "Tap folds"); `machine` is the page its row menu opens ("Open machine"), when there is one.
   */
  readonly group?: { readonly id: string; readonly label: string; readonly machine?: WindowTarget };
  /** A session's state and what happened in it since the person looked. */
  readonly state?: "open" | "detached" | "exited";
  readonly mark?: "output" | "ok" | "fail";
  /** What the row's menu offers besides opening, adding to a workspace and copying its link. */
  readonly actions?: () => readonly RowAction[];
}

/** The line mark of a section. Console shows the prompt itself, without a frame round it. */
export const sectionIcon = (section: string): string => section === "console" ? ICON.terminal : viewIcon(section);

/** Where a page of a section stands among its sections: Settings last. */
const sectionRank = (section: string): number => section === "settings" ? 2 : section === "docs" ? 1 : 0;

/** Callbacks the layout strip uses to place the shell's existing frames. */
export interface ShellStripHost {
  window(item: ShellWindow): HTMLElement | undefined;
  compact(): boolean;
  workspaceRows(): { id: string; rect: DOMRect; label: string }[];
  addToWorkspace(target: WindowTarget, id: string): void;
  /** Hears whether a placed window has room to split, and hides its controls that would do nothing (window-controls.ts). */
  fitted(item: ShellWindow, room: { readonly right: boolean; readonly down: boolean }): void;
}

/** Hooks for the layout, sidebar and phone frame. */
export interface ShellOptions {
  core: CoreScreen;
  registry: WindowRegistry;
  layout: ShellLayout;
  person?: { name: string; username: string };
  navigation?(): readonly NavigationTarget[];
  createStrip(host: ShellStripHost): ShellStrip;
  /** This resolves after the signed-in store has applied the initial saved view. */
  restored?: Promise<unknown>;
  /** A just-opened private request overrides the saved launch place. */
  initialTarget?: WindowTarget;
  /** Makes a terminal window the Quick Terminal's card. Absent where the card cannot show it. */
  float?(target: WindowTarget, tile: DOMRect, radius: number): (() => void) | undefined;
  refreshInbox?(): void;
  /** What the menus offer for named workspaces. Absent while this account cannot save one. */
  workspaces?: WorkspaceMenus;
}

/** The workspace actions of the row menus and the window menus. */
export interface WorkspaceMenus {
  /** Puts one target into a workspace. */
  add(target: WindowTarget): RowAction[];
  /** Puts one target into a workspace at once, or into a new one, and says so. */
  put(target: WindowTarget, id?: string): void;
  /** Keeps the windows on screen as a new workspace. */
  save(): RowAction[];
  /** What a workspace's own row offers. */
  menu(id: string): RowAction[];
}

/** The public entry points used by the palette and the phone dock. */
export interface Shell {
  readonly root: HTMLElement;
  open(target: WindowTarget, where?: WindowPlacement): void;
  link(target: WindowTarget): string | undefined;
  go(section: string): void;
  /**
   * Opens `section` in place of the current history entry instead of adding one, so Back does not return to a place the
   * shell left on its own (a hidden Secrets section, #830).
   */
  goInstead(section: string): void;
  focus(id: string): void;
  close(): void;
  step(forward: boolean): boolean;
  toggleSidebar(): void;
  phone(): boolean;
  focused(): string | null;
  windows(): Array<{ id: string; name: string; detail?: string; icon: string }>;
  /** The item actions of the focused window. */
  actions(): readonly CapsuleAction[];
  /** The focused window's menu rows, the list its title pill opens on a desktop and a phone's machine pill opens. */
  menu(): WindowMenuItem[];
  /** What the focused window shows. */
  focusedTarget(): WindowTarget | undefined;
  /** Shows where the Quick Terminal's card would dock while it is dragged. */
  dragCard(event: PointerEvent, drop: (destination: ShellDestination) => void): void;
  /** Puts a target at a place in the row and gives it the keys. Returns the window's id. */
  insert(target: WindowTarget, to: ShellDestination): string | undefined;
  /** A window's element. */
  tile(id: string): HTMLElement | undefined;
  /** Scrolls the row until a window is in view; the keys stay where they are. */
  reveal(id: string): void;
  /** What the palette offers for the window with the keys: its menu, and the splits of its header. */
  commands(): { id: string; label: string; icon: string; run(): void }[];
  activeSection(): string | undefined;
  sidebarOpen(): boolean;
  back(): boolean;
  canGoBack(): boolean;
  sections(): readonly CapsuleTab[];
  setOverlayActive(active: boolean): void;
  refresh(): void;
  shown(): HTMLElement | undefined;
  refreshNavigation(): void;
  onChange(listener: () => void): () => void;
  dispose(): void;
}

/** A live frame paired with its most recent layout target and its title gesture cleanup. */
interface Slot { item: ShellWindow; frame: WindowFrame; offTitle: () => void }

/** Compares route identity without depending on object identity across stored snapshots. */
const sameTarget = (a: WindowTarget, b: WindowTarget): boolean => a.section === b.section && a.kind === b.kind && a.ref === b.ref;

/** Gives a section's stable route name its sidebar label. */
export const sectionLabel = (section: string): string => section === "app-windows" ? "Screen sharing" : section.replace(/(^|-)([a-z])/g, (_, boundary: string, letter: string) => `${boundary ? " " : ""}${letter.toUpperCase()}`);

/** The words of a place without windows, and the way to open its first one. */
function createEmptyPage(open: () => void): { root: HTMLElement; update(shown: boolean, workspace: boolean): void } {
  const root = document.createElement("div");
  root.className = "sh-nothing";
  root.hidden = true;
  const mark = document.createElement("span");
  mark.className = "sh-nothing-mark";
  mark.innerHTML = lineIcon(ICONS.views);
  const words = document.createElement("p");
  const button = createButton("Open the default windows", "primary");
  button.addEventListener("click", open);
  root.append(mark, words, button);
  return { root, update(shown, workspace) {
    root.hidden = !shown;
    words.textContent = workspace ? "This workspace is empty. Use a window's menu to add to it." : "No windows here.";
    button.hidden = workspace;
  } };
}

/** Mounts a single account-owned shell and releases its resources on sign-out or remount. */
export function mountShell(options: ShellOptions): Shell {
  const { core, registry, layout } = options;
  const lifetime = new AbortController();
  const { signal } = lifetime;
  const root = document.createElement("main");
  root.className = "sh-root";
  const area = document.createElement("div");
  area.className = "sh-main";
  // The compact switch (packages/ui/shell.css): with a pointer, a switch never fills a 32 px row.
  root.dataset.switch = "compact";
  const narrow = matchMedia("(max-width: 639px)");
  let sidebarOpen = !narrow.matches;
  let capture: string | undefined;
  let launched = false;
  let overlayActive = false;
  let applyingRoute = false;
  let lastAddress = location.hash;
  /** The row the arrow keys are on, while its place is only previewed. */
  let previewed: string | undefined;
  const historyId = crypto.randomUUID();

  /** Returns the depth of this mount's page history, excluding the page that opened the app. */
  const depth = (): number => history.state?.shellHistory === historyId ? history.state.shellDepth ?? 0 : 0;
  let arrangementKey = "";
  const slots = new Map<string, Slot>();
  /** Each list's last choice this session, by the list's own target, so a list shown again keeps the keys on it (#830). */
  const lastChoice = new Map<string, WindowTarget>();
  const listeners = new Set<() => void>();
  const destinations = new Map<string, ShellAddress>();
  /** The product's own data for each sidebar row, by the same id. */
  const navigationRows = new Map<string, NavigationTarget>();
  /** The machine page of each host caption in the sidebar, by the caption's row id, for its "Open machine" menu row. */
  const groupMachines = new Map<string, WindowTarget>();

  /** Writes on explicit change. History traversal updates the view without appending an entry. */
  const writeAddress = (replace = false): void => {
    if (!launched || applyingRoute) return;
    const place = layout.current().current;
    const arrangement = layout.active();
    const focused = arrangement.columns.flatMap((column) => column.windows).find((win) => win.id === arrangement.focus);
    if (focused?.provisional || layout.previewing()) return;
    const hash = formatAddress(registry, "section" in place && focused?.target.section === place.section
      ? { section: place.section, target: focused.target }
      : "workspace" in place && focused ? { workspace: place.workspace, slot: focused.id } : place);
    if (!hash || hash === location.hash) return;
    if (replace) history.replaceState({ ...history.state, shellHistory: historyId, shellDepth: depth() }, "", hash);
    else history.pushState({ ...history.state, shellHistory: historyId, shellDepth: depth() + 1 }, "", hash);
    lastAddress = hash;
  };

  /** Applies one edit to the visible arrangement. */
  const edit = (operation: { type: "focus" | "close" | "maximise" | "scroll"; id: string } | { type: "restore" }): boolean =>
    layout.commit({ type: "arrange", place: layout.current().current, operation }).changed;

  /** Focus and teardown of any other view release the previous capture. */
  const setCapture = (id?: string): void => {
    if (capture === id) return;
    if (capture) slots.get(capture)?.frame.capture(false);
    capture = id;
    if (id) slots.get(id)?.frame.capture(true);
    root.toggleAttribute("data-keyboard-capture", Boolean(id));
    core.stage.toggleAttribute("data-shell-capture", Boolean(id));
    core.lockToolbarRow(id ? "keys" : undefined);
  };

  /** Only sections with a live navigation entry appear in the sidebar or dock. */
  const sectionsForNavigation = (): CapsuleTab[] => registry.sections()
    .filter((section) => registry.inSection(section).some((definition) => definition.navigation?.() !== undefined))
    .sort((a, b) => sectionRank(a) - sectionRank(b))
    .map((id) => ({ id, label: sectionLabel(id), icon: sectionIcon(id) }));

  /** Opens what a window's split shows, next to that window. */
  const openNear = (id: string, where: WindowPlacement): void => {
    const target = slots.get(id)?.item.target;
    if (!target) return;
    edit({ type: "focus", id });
    open(registry.get(target)?.splitTarget?.(target.ref) ?? target, where);
  };

  /** Sections the person folded while they are on screen, and those they opened while they are not. */
  const folded = new Set<string>();
  const expanded = new Set<string>();

  /** The rows under one section: its pages in order, and the live things the product lists. */
  const leavesOf = (section: string, supplied: readonly NavigationTarget[]): BranchLeaf[] => {
    const pages = registry.inSection(section)
      .filter((definition) => definition.route && (!definition.phoneOnly || narrow.matches))
      .sort((a, b) => (a.order ?? 50) - (b.order ?? 50))
      .flatMap((definition): NavigationTarget[] => {
        const ref = definition.navigation?.();
        return ref === undefined ? [] : [{ target: { section, kind: definition.kind, ref }, label: definition.title, icon: definition.icon }];
      });
    const leaves: BranchLeaf[] = [];
    let group = "";
    for (const row of [...pages, ...supplied.filter((item) => item.target.section === section)]) {
      const hash = formatAddress(registry, { section, target: row.target });
      // The section's own head is its root page.
      if (!hash || hash === `#/${section}` || destinations.has(hash)) continue;
      destinations.set(hash, { section, target: row.target });
      navigationRows.set(hash, row);
      if (row.group && row.group.id !== group) {
        leaves.push({ id: `group:${row.group.id}`, label: row.group.label, heading: true, line: ICON.host });
        if (row.group.machine) groupMachines.set(`group:${row.group.id}`, row.group.machine);
      }
      group = row.group?.id ?? "";
      // A row of a group (a session of a host) is that group's child in the tree: one level under its caption, with its own branch.
      leaves.push({
        id: hash, label: row.name ?? row.label, ...(row.group ? { depth: 1 as const } : {}),
        line: row.icon && !row.icon.startsWith("<svg") ? row.icon : sectionIcon(section),
        ...(row.state ? { state: row.state } : {}), ...(row.mark ? { mark: row.mark } : {}),
      });
    }
    return leaves;
  };

  /** Builds the sidebar from available registrations. A hidden page contributes no row. */
  const refreshNavigation = (): void => {
    destinations.clear();
    navigationRows.clear();
    groupMachines.clear();
    const place = layout.current().current;
    const focus = layout.active().focus;
    const target = focus ? slots.get(focus)?.item.target : undefined;
    const current = "section" in place ? place.section : "workspaces";
    const named = Object.entries(layout.current().workspaces);
    for (const [workspace] of named) destinations.set(`workspace:${workspace}`, { workspace });
    const workspaces: BranchSection | undefined = named.length ? {
      id: "workspaces", label: "Workspaces", line: ICONS.views, open: !folded.has("workspaces"), meta: String(named.length),
      leaves: named.map(([workspace, value]) => ({ id: `workspace:${workspace}`, label: value.name, line: ICONS.views })),
    } : undefined;
    const supplied = options.navigation?.() ?? [];
    let active = "workspace" in place ? `workspace:${place.workspace}` : place.section;
    const sections: BranchSection[] = [];
    for (const { id, label, icon } of sectionsForNavigation()) {
      destinations.set(id, { section: id });
      const leaves = leavesOf(id, supplied);
      // The head's count is the things listed under the groups (Console: the sessions, never the hosts), counted from the rows
      // actually drawn, so it always matches what is under the head.
      const listed = leaves.filter((leaf) => leaf.depth).length;
      sections.push({
        id, label, line: icon ?? sectionIcon(id), leaves, goes: true,
        open: current === id ? !folded.has(id) : expanded.has(id),
        ...(listed ? { meta: String(listed) } : {}),
      });
      if ("section" in place && place.section === id && target) {
        const hash = formatAddress(registry, { section: id, target });
        // A choice with no row of its own (an item) lights the row of the list it belongs to (its vault), as the list does.
        const parent = listAddress(registry, id, target);
        if (hash && navigationRows.has(hash)) active = hash;
        else if (parent && navigationRows.has(parent)) active = parent;
        else {
          // A list lights the row of the choice that its window beside shows.
          const chosen = layout.active().columns.flatMap((column) => column.windows).find((item) => registry.get(item.target)?.list === target.kind)?.target ?? target;
          active = [...navigationRows].find(([, row]) => sameTarget(row.target, chosen))?.[0] ?? active;
        }
      }
    }
    sidebar.render({ workspaces, sections, active, current, title: current === "workspaces" ? "Workspaces" : sectionLabel(current) });
    syncSidebar(false);
  };

  /** Lists or hides a section's rows. A section off screen remembers that the person opened it. */
  const fold = (id: string, open: boolean): void => {
    const place = layout.current().current;
    if (id === "workspaces" || ("section" in place && place.section === id)) { if (open) folded.delete(id); else folded.add(id); }
    else if (open) expanded.add(id);
    else expanded.delete(id);
    refreshNavigation();
  };

  /** What a row's menu offers. A section's head offers nothing that a row below does not. A host's caption opens its machine. */
  const rowActions = (id: string): RowAction[] => {
    const machine = groupMachines.get(id);
    // It goes to the machine's page as a row of the Mesh list does, and closes the phone's drawer as a row does.
    if (machine) return [{ id: "open-machine", label: "Open machine", icon: ICON.host, run: () => {
      layout.endPreview(false);
      goAddress({ section: machine.section, target: machine });
      if (narrow.matches) { sidebarOpen = false; syncSidebar(); }
      writeAddress();
    } }];
    const address = destinations.get(id);
    if (!address) return [];
    if ("workspace" in address) return options.workspaces?.menu(address.workspace) ?? [];
    const { target } = address;
    if (!target) return [];
    const url = link(target);
    return [
      { id: "new-window", label: "Open beside", icon: ICONS.newRight, swipe: "right", swipeKeeps: true, swipeLabel: "Beside", run: () => {
        layout.commit({ type: "open", place: { section: target.section } });
        open(target, "beside");
        if (narrow.matches) { sidebarOpen = false; syncSidebar(); }
      } },
      ...(options.workspaces?.add(target) ?? []),
      ...(url ? [{ id: "link", label: "Copy link", icon: ICONS.link, run: () => copyLink(url) }] : []),
      ...(navigationRows.get(id)?.actions?.() ?? []),
    ];
  };

  /** Puts a window's address on the clipboard and says so. */
  const copyLink = (url: string): void => {
    void writeClipboard(url).then((ok) => { core.toast.show({ message: ok ? "Link copied." : "Couldn't copy the link." }); });
  };

  /** Shows a row's place without saving it, for the arrow keys. */
  const previewRow = (id: string): void => {
    const address = destinations.get(id);
    if (!address) return;
    const place: ShellPlace = "workspace" in address ? { workspace: address.workspace } : { section: address.section };
    const initial = "section" in address ? address.target ?? landing(address.section) : undefined;
    const shown = layout.preview(place, "section" in address && (address.target || !hasWindows(place)) ? initial : undefined);
    if (shown) strip.reveal(shown);
  };

  /** True when a place already has an arrangement, which its row shows as it was left. */
  const hasWindows = (place: ShellPlace): boolean => "section" in place
    ? Boolean(layout.saved().sections[place.section]?.columns.length) : true;

  /** The page a section's own name opens: its landing page on a wide screen, else its root page. */
  const landing = (section: string): WindowTarget | undefined => {
    const chosen = narrow.matches ? undefined : registry.inSection(section).find((definition) => definition.landing && definition.navigation?.() !== undefined);
    if (chosen) return { section, kind: chosen.kind, ref: "" };
    const address = parseAddress(registry, `#/${encodeURIComponent(section)}`);
    return address && "target" in address ? address.target : undefined;
  };

  /** Navigates to a section or workspace and selects its explicitly linked view. */
  const goAddress = (address: ShellAddress): boolean => {
    if ("workspace" in address && !Object.hasOwn(layout.current().workspaces, address.workspace)) return false;
    if ("section" in address && registry.inSection(address.section).length === 0) return false;
    layout.commit({ type: "open", place: "section" in address ? { section: address.section } : { workspace: address.workspace } });
    if ("section" in address) {
      const target = address.target ?? landing(address.section);
      const definition = target && !narrow.matches ? registry.get(target) : undefined;
      const list = definition?.list;
      if (target && list) {
        // The list this choice belongs to: a nested list (a vault's items) is named by the choice's own reference, so a deep
        // link to an item opens that vault's list beside it, not an empty list with no vault (#830).
        const listTarget: WindowTarget = { section: target.section, kind: list, ref: definition?.listRef?.(target.ref) ?? "" };
        // One list of a kind at a time, as `follow` keeps one choice: a list of this kind already open is reused, and shows the
        // new list in place when it is another one (another vault), so moving between vaults by address, Back or Forward never
        // leaves the old list behind as a column of its own. Only with no such list does a new one open.
        const lists = layout.active().columns.flatMap((column) => column.windows).find((item) => item.target.section === listTarget.section && item.target.kind === listTarget.kind);
        if (lists) {
          edit({ type: "focus", id: lists.id });
          if (!sameTarget(lists.target, listTarget)) layout.replaceTarget(lists.id, listTarget, registry.get(listTarget)?.persist !== false);
        } else open(listTarget);
        follow(target);
        const child = layout.active().columns.flatMap((column) => column.windows).find((item) => sameTarget(item.target, target));
        if (child) focus(child.id);
      } else if (target && (address.target || !layout.active().columns.length)) open(target, "current");
    } else if (address.slot) {
      focus(address.slot);
    }
    return true;
  };

  /** Resolves palette and view actions through the same target registry. */
  const open = (target: WindowTarget, where: WindowPlacement = "current"): void => {
    const definition = registry.get(target);
    if (!definition) return;
    const place = layout.current().current;
    if (where === "current" && "section" in place && target.section !== place.section) {
      layout.commit({ type: "open", place: { section: target.section } });
    }
    if (where === "follow") { follow(target); return; }
    if (!definition.route) layout.provisional(target, where);
    else layout.open(target, where, { persist: definition.persist !== false });
    writeAddress();
    const focused = layout.active().focus;
    if (focused) focus(focused);
  };

  /**
   * Shows a list's choice. A wide screen keeps the list and shows the choice in one window beside it, and the list keeps
   * the keys, so the arrows go on through it. A phone shows one page, so there the choice takes the page.
   */
  const follow = (target: WindowTarget): void => {
    if (narrow.matches) { open(target); return; }
    const from = layout.active().focus;
    const shown = layout.active().columns.flatMap((column) => column.windows).find((item) => item.target.section === target.section && item.target.kind === target.kind);
    if (shown && sameTarget(shown.target, target)) return;
    if (shown) { edit({ type: "focus", id: shown.id }); layout.open(target, "current"); }
    else {
      layout.open(target, "beside");
      const { columns } = layout.active();
      const at = columns.findIndex((column) => column.windows.some((item) => item.id === from));
      const list = columns[at], child = columns[at + 1];
      // A new pair starts with the list as the narrower side.
      if (list && child) layout.commit({ type: "arrange", place: layout.current().current, operation: { type: "resize", divider: { type: "columns", first: list.id, second: child.id }, first: 0.3, second: 0.5 } });
    }
    if (from) edit({ type: "focus", id: from });
    // The choice is what the person asked to see: bring its window fully on screen, even where the row is wider than the screen
    // (a third column at 1000 px opened 150 px past the edge, with its actions out of reach, #830). The list keeps the keys.
    // A window already whole on screen does not move the row, and a choice made with the keys is shown at once, without a
    // smooth scroll (TASTE: keyboard actions never animate).
    const chosen = layout.active().columns.flatMap((column) => column.windows).find((item) => sameTarget(item.target, target));
    if (chosen) strip.reveal(chosen.id, !triggeredByKeyboard());
    writeAddress(true);
  };

  /** Keeps the current origin, path and query when sharing a stable target. */
  const link = (target: WindowTarget): string | undefined => {
    if (registry.get(target)?.shareable === false) return undefined;
    const hash = formatAddress(registry, { section: target.section, target });
    if (!hash) return undefined;
    const url = new URL(location.href);
    url.hash = hash;
    return url.href;
  };

  /** Changes the active window, reveals it and hands it the keys. */
  const focus = (id: string): void => {
    if (!slots.has(id)) return;
    edit({ type: "focus", id });
    strip.reveal(id);
    slots.get(id)?.frame.focus();
    writeAddress();
  };

  /** Gives the selected window the whole area, then returns it to its column. */
  const maximise = (id: string): void => {
    if (layout.active().maximised === id) edit({ type: "restore" });
    else edit({ type: "maximise", id });
  };

  /**
   * Removes one window and returns focus to the layout's chosen neighbour. With `replace` the close adds no history entry: the
   * neighbour's focus is held back from writing its own address, and the one write replaces the current entry.
   */
  const close = (id: string, replace = false): void => {
    if (!edit({ type: "close", id })) return;
    const next = layout.active().focus;
    if (next) {
      const outer = applyingRoute;
      if (replace) applyingRoute = true;
      try { focus(next); } finally { applyingRoute = outer; }
    }
    writeAddress(replace);
  };

  /** Back to the windows a section starts with. A workspace is the person's own, so it has nothing to go back to. */
  const resetLayout = (): void => {
    const { current } = layout.current();
    if (!("section" in current)) return;
    for (const { windows } of layout.active().columns) for (const { id } of windows) edit({ type: "close", id });
    if (goAddress(current)) writeAddress();
  };

  /** What the controls rule (window-controls.ts) needs to know about one window, with the room the strip measured for it. */
  const controlsOf = (id: string, room: { readonly right: boolean; readonly down: boolean }): ControlContext => ({
    windows: layout.active().columns.reduce((sum, column) => sum + column.windows.length, 0),
    maximised: layout.active().maximised === id,
    roomRight: room.right, roomDown: room.down, closable: true, phone: narrow.matches,
  });

  /** Builds window menu actions without reading or recreating the content. */
  const frameActions = (id: string) => ({
    activate() { if (edit({ type: "focus", id })) writeAddress(true); },
    // A pointer sees the windows glide; a key does not.
    maximise: () => { if (triggeredByKeyboard()) maximise(id); else strip.glide(() => maximise(id)); },
    close: () => { if (triggeredByKeyboard()) close(id); else strip.glide(() => close(id)); },
    split: (direction: "right" | "down") => openNear(id, direction === "right" ? "split-right" : "split-down"),
    place: (direction: "right" | "down") => openNear(id, direction === "right" ? "beside" : "below"),
    metadataChanged: () => { for (const listener of listeners) listener(); },
    failed: () => { core.toast.show({ message: "Couldn't open this window.", tone: "error" }); },
    actionMenu() {
      const current = slots.get(id)?.item.target;
      const url = current ? link(current) : undefined;
      const tile = narrow.matches ? undefined : slots.get(id)?.frame.root;
      const float = current && tile ? options.float?.(current, tile.getBoundingClientRect(), Number.parseFloat(getComputedStyle(tile).borderTopLeftRadius) || 0) : undefined;
      const inSection = "section" in layout.current().current;
      return [
        ...(url ? [{ id: "copy-link", label: "Copy link", icon: ICONS.link, run: () => copyLink(url) }] : []),
        ...(current && tile && float ? [{ id: "float", label: "Float as quick terminal", icon: ICONS.terminal, run() { close(id); float(); } }] : []),
        ...(current ? options.workspaces?.add(current) ?? [] : []),
        ...(options.workspaces?.save() ?? []),
        // The same rule as the header (window-controls.ts): the only window has no Maximise, here or there. As there, a pointer sees the
        // windows glide and a key does not.
        ...(controlHasEffect("maximise", controlsOf(id, { right: true, down: true })) ? [{ id: "maximise", label: layout.active().maximised === id ? "Restore" : "Maximise", icon: layout.active().maximised === id ? ICONS.restore : ICONS.expand, run: () => { if (triggeredByKeyboard()) maximise(id); else strip.glide(() => maximise(id)); } }] : []),
        ...(narrow.matches ? [] : arrangeActions(layout, id, (moved) => { strip.reveal(moved, true); focus(moved); })),
        ...(inSection && !narrow.matches ? [{ id: "reset", label: "Reset layout", icon: ICONS.restart, run: resetLayout }] : []),
        { id: "close", label: "Close window", icon: ICONS.close, run: () => close(id) },
      ];
    },
  });

  /** Detaches removed frames and keeps resources for stable window IDs, including promotion. */
  const render = (): void => {
    const { current } = layout.current();
    const nextKey = "section" in current ? `section:${current.section}` : `workspace:${current.workspace}`;
    const arrangement = layout.active();
    const windows = arrangement.columns.flatMap((column) => column.windows);
    const previous = new Map(windows.map((item) => [item.id, item]));
    if (capture && (capture !== arrangement.focus || document.hidden || nextKey !== arrangementKey)) setCapture();
    for (const [id, slot] of slots) {
      const next = previous.get(id);
      const promoted = slot.item.provisional && slot.item.target.kind === "new-terminal"
        && next?.target.kind === "terminal" && !next.provisional;
      if (nextKey === arrangementKey && next && (promoted || sameTarget(slot.item.target, next.target))) {
        slot.item = next;
      } else {
        if (capture === id) setCapture();
        slot.offTitle();
        slot.frame.dispose();
        slots.delete(id);
      }
    }
    arrangementKey = nextKey;
    for (const item of windows) {
      const definition = registry.get(item.target);
      if (slots.has(item.id) || !definition) continue;
      const icon = definition.icon.startsWith("<svg") ? definition.icon : lineIcon(definition.icon);
      const frame = createWindowFrame(core.stage, { ...definition, icon }, {
        id: item.id, target: item.target, focus: () => focus(item.id),
        close: (replace) => close(item.id, replace), open, link,
        replaceTarget(target) {
          const next = registry.get(target);
          if (slots.get(item.id)?.frame !== frame || !next?.route) return;
          if (layout.replaceTarget(item.id, target, next.persist !== false).changed) writeAddress(true);
        },
        setCapture(active) {
          if (active && arrangementKey === nextKey && layout.active().focus === item.id && slots.get(item.id)?.frame.captures) {
            setCapture(item.id);
            focus(item.id);
          } else if (!active && capture === item.id) setCapture();
        },
      }, frameActions(item.id));
      const pill = frame.root.querySelector<HTMLElement>(".ui-window-pill")!;
      slots.set(item.id, { item, frame, offTitle: strip.bindTitle(pill, item.id) });
    }
    // Each list hears its choice: the window beside it whose definition names this list's kind and, for a nested list, this
    // list's reference, or else the last such page shown in this session (closed, or left with Back on a phone). A list swapped
    // in place or reached by address, Back or Forward fills only a row that is open, and keeps the keys on its last choice (#830).
    const listKey = (target: WindowTarget): string => `${target.section}\n${target.kind}\n${target.ref}`;
    for (const item of windows) {
      const definition = registry.get(item.target);
      if (definition?.list) lastChoice.set(listKey({ section: item.target.section, kind: definition.list, ref: definition.listRef?.(item.target.ref) ?? "" }), item.target);
    }
    for (const slot of slots.values()) {
      const own = slot.item.target;
      const beside = windows.find((item) => {
        const definition = registry.get(item.target);
        return item.target.section === own.section && definition?.list === own.kind && (definition.listRef?.(item.target.ref) ?? "") === own.ref;
      });
      slot.frame.choose(beside?.target ?? lastChoice.get(listKey(own)), Boolean(beside));
    }
    // Deactivate the old terminal before the new one takes the common input tray.
    const covering = arrangement.maximised;
    for (const [id, slot] of slots) if (id !== arrangement.focus) slot.frame.present(false, !document.hidden && !narrow.matches && (!covering || covering === id));
    const focused = arrangement.focus ? slots.get(arrangement.focus) : undefined;
    // A previewed window is only looked at: the keys stay on the sidebar row.
    focused?.frame.present(!document.hidden && !overlayActive && !layout.previewing(), !document.hidden && (!covering || covering === arrangement.focus));
    for (const [id, slot] of slots) {
      slot.frame.setMaximised(covering === id);
      slot.frame.setPreview(layout.previewing() && id === arrangement.focus);
    }
    area.toggleAttribute("data-covering", Boolean(covering));
    empty.update(windows.length === 0, "workspace" in current);
    strip.update();
    refreshNavigation();
    for (const listener of listeners) listener();
  };

  /** Makes hidden sidebar controls inert and leaves the current frame intact. */
  const syncSidebar = (notify = true): void => {
    const phone = narrow.matches;
    const covered = !phone && Boolean(layout.active().maximised);
    root.toggleAttribute("data-phone", phone);
    document.documentElement.toggleAttribute("data-shell-phone", phone);
    root.toggleAttribute("data-phone-sidebar", phone && sidebarOpen);
    root.toggleAttribute("data-sidebar-closed", !phone && !sidebarOpen);
    root.toggleAttribute("data-covered", covered);
    sidebar.root.inert = !sidebarOpen || covered;
    // What a phone's open sidebar slid aside takes no keys.
    area.inert = phone && sidebarOpen;
    sidebar.toggle.setAttribute("aria-expanded", String(sidebarOpen));
    if (phone && sidebarOpen) setCapture();
    if (notify) for (const listener of listeners) listener();
  };

  /** Opening the sidebar can ask for fresh data without a background timer. */
  const toggleSidebar = (): void => {
    sidebarOpen = !sidebarOpen;
    syncSidebar();
    if (sidebarOpen) options.refreshInbox?.();
    if (sidebarOpen && triggeredByKeyboard()) sidebar.focus();
  };

  // A tap on the dimmed page beside the slide-over closes it. The scrim is the root's own pseudo-element, so that tap lands on the root itself.
  root.addEventListener("click", (event) => { if (narrow.matches && sidebarOpen && event.target === root) { sidebarOpen = false; syncSidebar(); } }, { signal });

  const sidebar = createShellSidebar({
    shell: root, core, ...(options.person ? { person: options.person } : {}),
    phone: () => narrow.matches,
    select(id, source: RowSource) {
      const address = destinations.get(id);
      if (!address) return;
      // What is already previewed keeps its window; anything else starts from where the preview began.
      layout.endPreview(layout.previewing() && previewed === id);
      previewed = undefined;
      const before = layout.current().current;
      goAddress(address);
      // On a phone a tap on another section's title goes to it and opens its list in the drawer, so the person sees what is in it before choosing
      // a row; a row, or the current section's own title, closes the drawer (owner, 2026-12-06: the drawer lists every section).
      const switched = "section" in address && !address.target && !("section" in before && before.section === address.section);
      if (narrow.matches && !switched) { sidebarOpen = false; syncSidebar(); }
      writeAddress();
      // A section's head keeps the keys in the tree, so the arrows can go on from there.
      const id2 = layout.active().focus;
      if ("section" in address && !address.target && !narrow.matches) { if (source === "keyboard") sidebar.focus(); }
      else if (id2) slots.get(id2)?.frame.focus();
    },
    preview(id) { previewed = id; previewRow(id); },
    cancelPreview() {
      const was = layout.previewing();
      previewed = undefined;
      layout.endPreview(false);
      return was;
    },
    leave() { const id = layout.active().focus; if (id) slots.get(id)?.frame.focus(); },
    fold, actions: rowActions,
    dragOut(id, label, event) {
      const address = destinations.get(id);
      if (address && "section" in address && address.target) strip.dragTarget(event, address.target, label);
    },
    openSettings: () => { goAddress({ section: "settings" }); writeAddress(); },
    toggle: toggleSidebar,
  });
  const strip = options.createStrip({
    window: (item) => slots.get(item.id)?.frame.root,
    compact: () => narrow.matches,
    workspaceRows() {
      if (!options.workspaces) return [];
      return [...sidebar.root.querySelectorAll<HTMLElement>('.sh-block-workspaces :is(.bm-leaf[data-id^="workspace:"], .bm-head)')].map((row) => {
        const rect = row.getBoundingClientRect();
        const id = row.dataset.id?.slice("workspace:".length) ?? "";
        const name = layout.saved().workspaces[id]?.name;
        return { id, rect, label: name ? `Add to ${name}` : "New workspace" };
      }).filter(({ rect }) => rect.width > 0 && rect.height > 0);
    },
    addToWorkspace: (target, id) => options.workspaces?.put(target, id || undefined),
    fitted: (item, room) => slots.get(item.id)?.frame.setControls(controlsOf(item.id, room)),
  });
  const empty = createEmptyPage(() => {
    const place = layout.current().current;
    if ("section" in place) { goAddress(place); writeAddress(); }
  });
  area.append(strip.root, empty.root);
  root.append(sidebar.root, area, sidebar.toggle);
  core.stage.dataset.shell = "";
  document.documentElement.dataset.shellType = "";
  document.documentElement.dataset.focusArrows = "off";
  core.stage.append(root);
  syncSidebar();

  const offLayout = layout.subscribe(render);
  /** Applies a route from the browser, including direct links made while this tab was open. */
  const fromHistory = (): void => {
    if (!launched || lastAddress === location.hash) return;
    lastAddress = location.hash;
    const address = parseAddress(registry, lastAddress);
    if (!address) return;
    applyingRoute = true;
    try { goAddress(address); }
    finally { applyingRoute = false; }
  };
  window.addEventListener("popstate", fromHistory, { signal });
  window.addEventListener("hashchange", fromHistory, { signal });
  document.addEventListener("visibilitychange", render, { signal });
  narrow.addEventListener("change", () => { sidebarOpen = !narrow.matches; syncSidebar(); render(); }, { signal });
  core.stage.addEventListener("focusin", (event) => {
    if (capture && event.target instanceof Node && !slots.get(capture)?.frame.root.contains(event.target)) setCapture();
  }, { signal });

  // With the keyboard up the floating bars step aside and the field in use scrolls into the part that is left.
  const watchKeyboard = (): void => {
    const up = narrow.matches && keyboardUp();
    const was = root.hasAttribute("data-keyboard");
    root.toggleAttribute("data-keyboard", up);
    const field = document.activeElement;
    if (up && !was && field instanceof HTMLElement && root.contains(field) && !field.closest(".terminal-host")) requestAnimationFrame(() => field.scrollIntoView({ block: "center", behavior: "instant" }));
  };
  window.visualViewport?.addEventListener("resize", watchKeyboard, { signal });
  window.addEventListener("resize", watchKeyboard, { signal });
  watchKeyboard();
  const palette = core.stage.querySelector<HTMLElement>("#palette");
  const stopEdges = palette ? attachPaletteEdges(palette).dispose : undefined;
  const stopPalette = palette ? followPaletteViewport(core.stage, palette, () => narrow.matches, () => root.querySelector<HTMLElement>(".sh-dock")?.offsetHeight ?? 0) : undefined;

  /** Goes to the window in a direction. Past the first column is the sidebar, and right of the sidebar are the windows. */
  const goTo = (direction: Direction): void => {
    const here = layout.active().focus;
    if (sidebar.root.contains(document.activeElement)) {
      if (direction === "right" && here) { layout.endPreview(false); focus(layout.active().focus ?? here); }
      return;
    }
    const next = here ? neighbour(layout.active(), here, direction) : undefined;
    if (next) {
      if (layout.active().maximised) edit({ type: "maximise", id: next });
      focus(next);
    } else if (direction === "left" && sidebarOpen && !layout.active().maximised) sidebar.focus();
  };
  const step = (forward: boolean): boolean => {
    const before = layout.active().focus;
    layout.step(forward);
    const next = layout.active().focus;
    if (!next || before === next) return false;
    focus(next);
    return true;
  };
  const held = (): string | null => layout.active().focus;
  const offKeys = bindShellKeys({
    captured: () => capture !== undefined,
    toggleCapture() {
      const id = held();
      if (!id || !slots.get(id)?.frame.captures) return false;
      setCapture(capture === id ? undefined : id);
      focus(id);
      return true;
    },
    split(direction) { const id = held(); if (id) openNear(id, direction === "right" ? "split-right" : "split-down"); },
    maximise() { const id = held(); if (id) maximise(id); },
    close() { const id = held(); if (id) close(id); },
    step, go: goTo,
    move(direction) {
      const id = held();
      if (id) arrangeActions(layout, id, (moved) => { strip.reveal(moved); focus(moved); }).find((action) => action.id === direction)?.run(root);
    },
    toggleSidebar,
  });
  // Escape restores a maximised window, unless something nearer wants it: a terminal, a field, a list's search, a menu.
  window.addEventListener("keydown", (event) => {
    if (event.key !== "Escape" || event.defaultPrevented || capture || !layout.active().maximised) return;
    if (document.querySelector("#palette:not([hidden]), .ui-anchored-popover")) return;
    if (event.target instanceof Element && event.target.closest(".terminal-host, input, textarea, [contenteditable], .ui-grouped-list")) return;
    event.preventDefault();
    edit({ type: "restore" });
  }, { signal });

  /** Restores the encrypted view before using the address as the launch override. */
  const launch = (): void => {
    if (signal.aborted) return;
    const target = options.initialTarget;
    const address = target ? { section: target.section, target } : parseAddress(registry, location.hash);
    const saved: ShellPlace = layout.current().current;
    applyingRoute = true;
    try {
      if (!address || !goAddress(address)) goAddress(saved) || goAddress({ section: "console" });
    } finally {
      applyingRoute = false;
      launched = true;
    }
    history.replaceState({ ...history.state, shellHistory: historyId, shellDepth: 0 }, "");
    render();
    writeAddress(true);
  };
  if (options.restored) void options.restored.then(launch, launch);
  else launch();

  return {
    root, open, link, focus, refreshNavigation,
    go(section) { if (goAddress({ section })) writeAddress(); },
    goInstead(section) {
      // A leave queued before sign-out can arrive after the shell is gone.
      if (signal.aborted) return;
      // Opening the section writes addresses of its own as windows open; held back here so the one write replaces the entry.
      const outer = applyingRoute;
      applyingRoute = true;
      let moved = false;
      try { moved = goAddress({ section }); } finally { applyingRoute = outer; }
      if (moved) writeAddress(true);
    },
    close() { const id = layout.active().focus; if (id) close(id); },
    step,
    toggleSidebar,
    phone: () => narrow.matches,
    activeSection() { const place = layout.current().current; return "section" in place ? place.section : undefined; },
    sidebarOpen: () => sidebarOpen,
    canGoBack: () => depth() > 0,
    back() {
      if (depth() === 0) return false;
      history.back();
      return true;
    },
    sections: sectionsForNavigation,
    refresh: render,
    setOverlayActive(active) {
      overlayActive = active;
      if (active) setCapture();
      render();
      const id = layout.active().focus;
      if (!active && id) slots.get(id)?.frame.focus();
    },
    focused: () => layout.active().focus,
    shown() {
      const id = layout.active().focus;
      return id ? slots.get(id)?.frame.root : undefined;
    },
    windows: () => layout.active().columns.flatMap(({ windows }) => windows.flatMap(({ id }) => {
      const frame = slots.get(id)?.frame;
      return frame ? [{ id, name: frame.title, ...(frame.detail ? { detail: frame.detail } : {}), icon: frame.icon }] : [];
    })),
    dragCard: (event, drop) => strip.dragCard(event, drop),
    insert(target, to) {
      const place = layout.current().current;
      const id = crypto.randomUUID();
      if (!layout.commit({ type: "arrange", place, operation: { type: "insert", id, target, column: crypto.randomUUID(), to } }).changed) return undefined;
      focus(id);
      writeAddress();
      return id;
    },
    tile: (id) => slots.get(id)?.frame.root,
    reveal: (id) => { strip.reveal(id, true); },
    commands() {
      const id = layout.active().focus;
      const frame = id ? slots.get(id)?.frame : undefined;
      if (!id || !frame) return [];
      const own = frameActions(id);
      const pill = frame.root.querySelector<HTMLElement>(".ui-window-pill") ?? frame.root;
      return [
        { id: "split-right", label: "Split right", icon: ICONS.splitRight, run: () => own.split("right") },
        { id: "split-down", label: "Split down", icon: ICONS.splitDown, run: () => own.split("down") },
        ...own.actionMenu().map((action) => ({ ...action, run: () => action.run(pill) })),
      ];
    },
    actions() {
      const id = layout.active().focus;
      return id ? slots.get(id)?.frame.actions ?? [] : [];
    },
    menu() {
      const id = layout.active().focus;
      return id ? slots.get(id)?.frame.menuItems() ?? [] : [];
    },
    focusedTarget() {
      const id = layout.active().focus;
      return id ? slots.get(id)?.item.target : undefined;
    },
    onChange(listener) { listeners.add(listener); return () => { listeners.delete(listener); }; },
    dispose() {
      lifetime.abort();
      setCapture();
      offLayout();
      offKeys();
      stopPalette?.();
      stopEdges?.();
      strip.dispose();
      sidebar.dispose();
      for (const { frame, offTitle } of slots.values()) { offTitle(); frame.dispose(); }
      slots.clear();
      listeners.clear();
      destinations.clear();
      navigationRows.clear();
      root.remove();
      delete core.stage.dataset.shell;
      delete document.documentElement.dataset.shellType;
      delete document.documentElement.dataset.shellPhone;
      delete document.documentElement.dataset.focusArrows;
    },
  };
}
