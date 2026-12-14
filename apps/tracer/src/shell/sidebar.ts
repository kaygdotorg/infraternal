// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The sidebar: three neighbouring blocks, each with its own scroll. The person's workspaces are at the top, the app's
 * sections follow them from the top of the middle block (owner, 2026-12-08: never centred) and the Inbox sits above the account. In a short window, and on a phone, they are
 * one scroll and the Inbox is its heading and count until it is pressed (D427). The Inbox is outside that scroll, below it, so
 * it never covers a row (owner, 2026-12-06: the Inbox covered "notes").
 *
 * The whole sidebar is one tab stop. The arrow keys move through it and only preview; Return or a click keeps, and
 * Escape or leaving drops the preview. On a phone the same element slides over the page and lists every section like the desktop's
 * sidebar, with the current one open (owner, 2026-12-06: "why did the sidebar layout completely change on mobile?").
 */
import { branchedMenu, branchRowId, type BranchSection, type BranchedMenu } from "../../../../packages/ui/src/branched";
import { attachEdges, type Edge } from "../../../../packages/ui/src/edge";
import { ICONS } from "../../../../packages/ui/src/icons";
import { attachRowMenu, type RowAction } from "../../../../packages/ui/src/row-menu";
import { createSidebarFoot } from "../../../../packages/ui/src/sidebar-foot";
import { createSplitHandle } from "../../../../packages/ui/src/split-handle";
import { currentUiScale } from "../../../../packages/ui/src/ui-scale";
import { readLocal, writeLocal } from "../../../../packages/ui/src/local-pref";
import type { CoreScreen } from "../core-screen";
import { lineIcon } from "../canvas/views/icons";
import { askSignOut } from "../sign-out";

/** The sidebar's rows, as the shell's live registrations describe them. A section's id is its row's id. */
export interface ShellNavigation {
  /** The person's workspaces, or nothing when there are none. */
  workspaces: BranchSection | undefined;
  sections: BranchSection[];
  /** The row of what the focused window shows. */
  active: string;
  /** The section on screen: its head is in the stronger colour. */
  current: string;
  /** The words of the current section, kept for the sidebar's heading on a wide screen. */
  title: string;
}

/** Who asked for a row: the keys stay in the tree after a section's head, and go to the window after a row. */
export type RowSource = "pointer" | "keyboard";

/** The shell owns navigation and the account lives in the existing signed-in screen. */
export interface SidebarOptions {
  shell: HTMLElement;
  core: CoreScreen;
  person?: { name: string; username: string };
  phone(): boolean;
  /** Keeps what a row names. */
  select(id: string, source: RowSource): void;
  /** Shows what a row names without keeping it. */
  preview(id: string): void;
  /** Drops a preview, if there is one. True when there was. */
  cancelPreview(): boolean;
  /** Gives the keys back to the window. */
  leave(): void;
  /** Changes whether a section's rows are listed. */
  fold(id: string, open: boolean): void;
  actions(id: string): RowAction[];
  dragOut(id: string, label: string, event: PointerEvent): void;
  openSettings(): void;
  toggle(): void;
}

/** The sidebar can refresh its data without replacing a window. */
export interface ShellSidebar {
  readonly root: HTMLElement;
  readonly toggle: HTMLButtonElement;
  render(navigation: ShellNavigation): void;
  /** Puts the keys on the row of what is on screen. */
  focus(): void;
  dispose(): void;
}

/** Builds the shell's common icon button. */
export function shellButton(label: string, icon: string): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "sh-icon-button";
  button.setAttribute("aria-label", label);
  button.dataset.tip = label;
  button.innerHTML = lineIcon(icon);
  return button;
}

/** Under this window height the three blocks become one scroll. */
const SHORT = "(max-height: 559px)";
/** The width the person chose on this device, kept at 100 % UI size so it scales with the size. */
const WIDTH_KEY = "tracer.shell.sidebar-width";
/** The rows the keys move through: section heads, rows, a host's caption (it folds its sessions) and the Inbox. */
const ROWS = ".bm-head, .bm-leaf, .bm-subhead[data-id], .ui-inbox-row";
/** The captions (hosts) this device keeps folded, by row id: a JSON array (owner, 2026-12-08: "Tap folds"). */
const FOLDED_KEY = "tracer.shell.folded-groups";

/** Reads the folded captions this device keeps; anything unreadable counts as none folded. */
function readFolded(): Set<string> {
  try {
    const saved: unknown = JSON.parse(readLocal(FOLDED_KEY) ?? "[]");
    return new Set(Array.isArray(saved) ? saved.filter((id): id is string => typeof id === "string") : []);
  } catch { return new Set(); }
}
/** The distance, in pixels, a press travels before it drags its row out. */
const DRAG_SLOP = 6;

/** One tree of the sidebar and what it was last drawn from. */
interface Tree { readonly block: HTMLElement; readonly root: HTMLElement; menu?: BranchedMenu; drawn: string }

/** Builds one block of the sidebar with its tree. */
function createTree(name: string): Tree {
  const block = document.createElement("div");
  block.className = `sh-block sh-block-${name}`;
  const root = document.createElement("div");
  root.className = "sh-tree";
  block.append(root);
  return { block, root, drawn: "" };
}

/** Mounts the shared trees, split handle and sidebar foot onto the shell. */
export function createShellSidebar(options: SidebarOptions): ShellSidebar {
  const life = new AbortController();
  const { signal } = life;
  const root = document.createElement("aside");
  root.className = "sh-sidebar";
  root.setAttribute("aria-label", "Sidebar");
  root.id = "tracer-shell-sidebar";
  const brand = document.createElement("header");
  brand.className = "sh-brand";
  const wordmark = document.createElement("span");
  wordmark.className = "sh-wordmark";
  wordmark.textContent = "infraternal";
  const close = shellButton("Hide sidebar", ICONS.sidebar);
  close.classList.add("sh-sidebar-close");
  close.addEventListener("click", options.toggle);
  brand.append(wordmark, close);
  const toggle = shellButton("Show sidebar", ICONS.sidebar);
  toggle.classList.add("sh-sidebar-open");
  toggle.setAttribute("aria-controls", root.id);
  toggle.addEventListener("click", options.toggle);
  const badge = document.createElement("span");
  badge.className = "sh-badge";
  badge.setAttribute("aria-hidden", "true");
  badge.hidden = true;
  toggle.append(badge);
  const title = document.createElement("h1");
  title.className = "sh-h1 sh-sidebar-title";

  const blocks = document.createElement("nav");
  blocks.className = "sh-blocks";
  const own = createTree("workspaces");
  const app = createTree("app");
  const inbox = document.createElement("div");
  inbox.className = "sh-block sh-block-inbox";
  // The two lists share one scroller on a phone and in a short window; the Inbox stays outside it, so it never covers a row.
  const scroller = document.createElement("div");
  scroller.className = "sh-scroll";
  scroller.append(own.block, app.block);
  blocks.append(scroller, inbox);
  const inboxMount = options.core.inboxMount;
  const previousInbox = { ...inboxMount };
  inboxMount.parent = inbox;
  inboxMount.before = null;
  // In one scroll the Inbox is its heading and count; a press on the heading lists what waits.
  inbox.addEventListener("click", (event) => {
    const card = (event.target as Element).closest<HTMLElement>(".ui-sidebar-card");
    if (card && root.hasAttribute("data-one-scroll") && !(event.target as Element).closest(".ui-inbox-list")) card.toggleAttribute("data-listed");
  }, { signal });
  /** With the sidebar closed the Inbox has no place of its own, so the toggle carries its count. */
  const countInbox = (): void => {
    const waiting = inbox.querySelector(".ui-inbox-count")?.textContent?.trim() ?? "";
    badge.hidden = !waiting;
    badge.textContent = waiting;
    const label = waiting ? `Show sidebar, ${waiting} in the Inbox` : "Show sidebar";
    toggle.setAttribute("aria-label", label);
    toggle.dataset.tip = label;
  };
  const inboxWatch = new MutationObserver(countInbox);
  inboxWatch.observe(inbox, { childList: true, subtree: true, characterData: true });
  countInbox();

  const foot = createSidebarFoot({
    displayName: options.person?.name || options.person?.username || "Settings",
    ...(options.person?.username ? { secondary: options.person.username, stage: options.core.stage,
      menu: [
        { id: "settings", label: "Settings", icon: ICONS.gear, run: options.openSettings },
        { id: "sign-out", label: "Sign out", icon: ICONS.signOut, run() { askSignOut(foot.user, options.core.toast); } },
      ],
    } : {}),
    onOpen: options.openSettings,
    action: { label: "Search", icon: ICONS.search, run: () => options.core.showPalette() },
  });

  /**
   * A size token in pixels at the current UI size. It reads the sidebar's computed style, so it is only meaningful while the
   * sidebar is in the document: detached, every token reads 0. The drag handle asks only during a drag, which needs a laid-out
   * sidebar.
   */
  const token = (name: string): number => Number.parseFloat(getComputedStyle(root).getPropertyValue(name)) * Number.parseFloat(getComputedStyle(document.documentElement).fontSize) || 0;
  const most = (): number => Math.min(token("--sh-sidebar-max"), window.innerWidth / 2);
  /** The person's chosen width in pixels at 100% UI size, or 0 for the standard width. */
  let chosen = Number(readLocal(WIDTH_KEY)) || 0;
  /** The docked width now: the person's choice within the token limits (the same clamp `.sh-root` applies in shell.css). */
  const width = (): number => Math.min(Math.max(chosen ? chosen * currentUiScale() : token("--sh-sidebar-standard"), token("--sh-sidebar-min")), most());
  /**
   * Writes the person's choice, unclamped, for the shell's grid. The grid clamps it to the min and max tokens and half the
   * window (shell.css), so the column is right at every width, UI size and moment without a resize listener.
   *
   * The clamp used to be computed here, in pixels from the tokens. It first ran while the sidebar was still detached, read every
   * token as 0, and wrote a 0 px column that lasted until the next window resize: a 24 px strip of sidebar padding over the page
   * (#691, owner 2026-12-09). In rem, the choice follows the UI size as the rest of the sidebar does.
   */
  const paintWidth = (): void => {
    if (chosen) options.shell.style.setProperty("--sh-sidebar", `${chosen / 16}rem`);
    else options.shell.style.removeProperty("--sh-sidebar");
  };
  const split = createSplitHandle({
    axis: "x", label: "Sidebar width",
    value: width, min: () => token("--sh-sidebar-min"), max: most,
    change(value) { chosen = Math.round(value / currentUiScale()); paintWidth(); },
    end: () => writeLocal(WIDTH_KEY, String(chosen)),
    reset() { chosen = 0; writeLocal(WIDTH_KEY, "0"); paintWidth(); },
  });
  split.root.classList.add("sh-sidebar-edge");
  root.append(brand, title, blocks, foot.root, split.root);

  // Rows pass under the wordmark and over the Inbox and the foot through the shared edge, in whichever box scrolls.
  const run = (): number => token("--sh-edge-run-side");
  /** Both edges of each box, laid together and measured together, so a mount of six lays the page out once (#1031). */
  const edgesOf = (boxes: HTMLElement[]): Edge[] => attachEdges(boxes.flatMap((box) => (["top", "bottom"] as const).map((side) => {
    const length = (): number => side === "bottom" ? run() * 1.5 : run();
    return [box, { side, size: length, run: length }] as const;
  })));
  const edges = edgesOf([blocks, own.block, app.block]);
  /**
   * The shared scroller's edges exist only while it scrolls (a phone, a short window): a tall sidebar leaves the scrolling to the
   * two lists, which have their own edges.
   */
  let scrollEdges: Edge[] = [];
  const syncScrollEdges = (): void => {
    const wanted = root.hasAttribute("data-one-scroll");
    if (wanted && !scrollEdges.length) scrollEdges = edgesOf([scroller]);
    else if (!wanted && scrollEdges.length) { for (const edge of scrollEdges) edge.dispose(); scrollEdges = []; }
  };

  let active = "";
  /** The hosts folded on this device. Kept across redraws and reloads; a host that left the list keeps its entry until it is unfolded. */
  const foldedGroups = readFolded();
  /**
   * Keeps a host's fold on this device and moves the sidebar's one tab stop if the fold hid it. Folding the host of the row on screen
   * would otherwise leave the only `tabIndex = 0` on a hidden session, and Tab would skip the whole tree. A focused row that is still
   * listed keeps the stop, so folding another host from the keys does not take it away.
   */
  const keepFold = (id: string, open: boolean): void => {
    if (open) foldedGroups.delete(id); else foldedGroups.add(id);
    writeLocal(FOLDED_KEY, JSON.stringify([...foldedGroups]));
    const focused = document.activeElement;
    roving(focused instanceof HTMLElement && blocks.contains(focused) && focused.matches(ROWS) && !folded(focused) ? focused : undefined);
  };
  /** Whether a row is hidden by a fold: of a folded section, or of a folded host. */
  const folded = (row: HTMLElement): boolean => Boolean(row.closest(".bm-sec:not([data-open]) .bm-fold, .bm-row[data-folded]"));
  /** Whether a row is on screen: not folded away, and laid out. The layout read is the expensive part, so ask it last. */
  const listed = (row: HTMLElement): boolean => !folded(row) && row.getClientRects().length > 0;
  const rows = (): HTMLElement[] => [...blocks.querySelectorAll<HTMLElement>(ROWS)].filter(listed);
  const idOf = (row: Element): string => row.classList.contains("bm-head") ? row.parentElement?.dataset.id ?? "" : (row as HTMLElement).dataset.id ?? "";
  /** The listed row of `id`. Only rows of that id are asked whether they are laid out: filtering them all first forced a layout read per row on every redraw. */
  const rowOf = (id: string): HTMLElement | undefined => {
    for (const row of blocks.querySelectorAll<HTMLElement>(ROWS)) if (idOf(row) === id && listed(row)) return row;
    return undefined;
  };
  /** One tab stop in the whole sidebar: the row of what is on screen. */
  const roving = (at?: HTMLElement): void => {
    // The tab stop goes on the row of what is on screen. Asking whether a row is laid out would force a layout right after a redraw, so
    // here a row counts when no fold hides it: on the way to a first paint that is what "laid out" comes to. A row in a folded host
    // gives its stop to the host.
    const all = [...blocks.querySelectorAll<HTMLElement>(ROWS)];
    const mine = all.find((row) => idOf(row) === active);
    const family = mine?.closest<HTMLElement>(".bm-row[data-folded]")?.dataset.parent;
    const current = mine && !folded(mine) ? mine : family ? all.find((row) => row.matches(".bm-subhead") && idOf(row) === family && !folded(row)) : undefined;
    const here = at ?? current ?? rows()[0];
    for (const row of blocks.querySelectorAll<HTMLElement>(`${ROWS}, .bm-subhead[tabindex]`)) { const index = row === here ? 0 : -1; if (row.tabIndex !== index || !row.hasAttribute("tabindex")) row.tabIndex = index; }
  };
  const keys = (row: HTMLElement): void => { roving(row); row.focus({ preventScroll: true }); row.scrollIntoView({ block: "nearest" }); };

  const draw = (tree: Tree, sections: BranchSection[], label: string): void => {
    tree.block.hidden = !sections.length;
    // The fold state is the one thing a section switch changes in a tree that otherwise stays the same: it is two attributes on the section
    // (the tree's own head press writes the same two), so it is applied in place. Rebuilding the whole tree for it cost a layout and a
    // style pass over every row on each switch.
    const signature = JSON.stringify(sections.map((section) => ({ ...section, open: undefined })));
    if (signature === tree.drawn && tree.menu) {
      // As a rebuilt tree would be, the changed sections are already in their shape: no fold plays.
      for (const section of sections) tree.menu.setOpen(section.id, Boolean(section.open), true);
      tree.menu.select(active, true, false);
      return;
    }
    tree.drawn = signature;
    const focused = tree.root.contains(document.activeElement) ? idOf(document.activeElement!) : "";
    tree.menu?.dispose();
    tree.menu = branchedMenu(tree.root, sections, { active, folded: foldedGroups, onFold: keepFold });
    tree.root.setAttribute("aria-label", label);
    // A rebuilt tree is already in its shape: no fold plays again.
    const parts = tree.root.querySelectorAll<HTMLElement>(".bm-sec");
    for (const part of parts) part.classList.add("no-motion");
    requestAnimationFrame(() => { for (const part of parts) part.classList.remove("no-motion"); });
    if (focused) rowOf(focused)?.focus({ preventScroll: true });
  };

  let shown: ShellNavigation | undefined;
  const short = matchMedia(SHORT);
  const render = (navigation: ShellNavigation): void => {
    shown = navigation;
    active = navigation.active;
    root.toggleAttribute("data-one-scroll", options.phone() || short.matches);
    syncScrollEdges();
    title.textContent = navigation.title;
    draw(own, navigation.workspaces ? [navigation.workspaces] : [], "Workspaces");
    draw(app, navigation.sections, "Sections");
    for (const part of blocks.querySelectorAll<HTMLElement>(".bm-sec")) part.classList.toggle("sh-current", part.dataset.id === navigation.current);
    // Focus keeps the tab stop only while its row is on screen: a row of a section or a host that was just folded stays in the DOM,
    // clipped, and Tab must not land on it.
    const held = document.activeElement instanceof HTMLElement && blocks.contains(document.activeElement) ? document.activeElement : undefined;
    roving(held && !folded(held) ? held : undefined);
  };
  short.addEventListener("change", () => { if (shown) render(shown); }, { signal });

  /** Lists or hides a section's rows, and leaves the keys on its head. */
  const setOpen = (id: string, open: boolean): void => {
    options.fold(id, open);
    const head = rowOf(id);
    if (head) keys(head);
  };
  const isOpen = (row: Element): boolean => Boolean(row.closest(".bm-sec")?.hasAttribute("data-open"));

  // The shared tree folds a section on a press of its head. Here a head goes to its section, and folds the one on screen.
  blocks.addEventListener("click", (event) => {
    const row = (event.target as Element).closest<HTMLElement>(".bm-head, .bm-leaf");
    if (!row) return;
    const id = idOf(row);
    if (!id || (row as HTMLButtonElement).disabled) return;
    event.stopPropagation();
    const source = event.detail === 0 ? "keyboard" : "pointer";
    if (row.classList.contains("bm-leaf")) { options.select(id, source); return; }
    if (id === "workspaces") { setOpen(id, !isOpen(row)); return; }
    if (id !== shown?.current) { options.fold(id, true); options.select(id, source); return; }
    // On a phone the drawer is a list to choose from: the current section's title goes to that section's page.
    if (options.phone()) { options.select(id, source); return; }
    const open = !isOpen(row);
    options.select(id, source);
    setOpen(id, open);
  }, { capture: true, signal });

  blocks.addEventListener("keydown", (event) => {
    if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const row = (event.target as Element).closest<HTMLElement>(ROWS);
    if (!row) return;
    const waits = row.classList.contains("ui-inbox-row");
    const list = rows();
    const at = list.indexOf(row);
    const to = { ArrowDown: at + 1, ArrowUp: at - 1, Home: 0, End: list.length - 1 }[event.key];
    if (to !== undefined) {
      event.preventDefault();
      event.stopPropagation();
      const next = list[Math.max(0, Math.min(list.length - 1, to))];
      if (!next || next === row) return;
      const id = next.matches(".ui-inbox-row, .bm-subhead") ? "" : idOf(next);
      keys(next);
      // The Workspaces heading, a host's caption and the Inbox show nothing of their own.
      if (id && id !== "workspaces") options.preview(id); else options.cancelPreview();
      // The preview may have redrawn the tree; the keys stay on the same row.
      const again = id ? rowOf(id) : next;
      if (again?.isConnected && document.activeElement !== again) keys(again);
    } else if (event.key === "Escape") {
      event.preventDefault();
      event.stopPropagation();
      if (options.cancelPreview()) rowOf(active)?.focus({ preventScroll: true }); else options.leave();
    } else if (waits) return;
    else if (row.matches(".bm-subhead")) {
      // A host's caption: Return and Space fold or unfold its sessions, Left folds (or goes up to the section), Right unfolds (or goes
      // down to the first session). From the keys a fold is instant (#427).
      const menu = (own.root.contains(row) ? own : app).menu;
      const id = idOf(row);
      const foldable = row.hasAttribute("data-foldable");
      const open = row.getAttribute("aria-expanded") === "true";
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        if (!event.repeat && foldable) menu?.setGroupOpen(id, !open, true);
      } else if (event.key === "ArrowLeft") {
        event.preventDefault();
        event.stopPropagation();
        if (foldable && open) { menu?.setGroupOpen(id, false, true); return; }
        const head = row.closest(".bm-sec")?.querySelector<HTMLElement>(".bm-head");
        if (head) { keys(head); if (idOf(head) !== "workspaces") options.preview(idOf(head)); }
      } else if (event.key === "ArrowRight") {
        event.preventDefault();
        event.stopPropagation();
        if (foldable && !open) { menu?.setGroupOpen(id, true, true); return; }
        const first = list[at + 1];
        if (first?.closest<HTMLElement>(".bm-row")?.dataset.parent === id) { keys(first); options.preview(idOf(first)); }
      }
    } else if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      if (event.repeat) return;
      const id = idOf(row);
      if (id === "workspaces") setOpen(id, !isOpen(row)); else options.select(id, "keyboard");
    } else if (event.key === "ArrowLeft") {
      event.preventDefault();
      event.stopPropagation();
      // A host's session goes up to its host.
      const family = row.closest<HTMLElement>(".bm-row[data-parent]")?.dataset.parent;
      const caption = family ? list.find((item) => item.matches(".bm-subhead") && idOf(item) === family) : undefined;
      if (caption) { keys(caption); options.cancelPreview(); return; }
      const head = row.closest(".bm-sec")?.querySelector<HTMLElement>(".bm-head");
      if (!head) return;
      if (row === head) { if (isOpen(row)) setOpen(idOf(head), false); return; }
      keys(head);
      if (idOf(head) !== "workspaces") options.preview(idOf(head));
    } else if (event.key === "ArrowRight") {
      event.preventDefault();
      event.stopPropagation();
      if (!row.classList.contains("bm-head")) { options.select(idOf(row), "keyboard"); return; }
      if (!isOpen(row)) { setOpen(idOf(row), true); return; }
      const first = list[at + 1];
      if (first?.classList.contains("bm-leaf")) { keys(first); options.preview(idOf(first)); }
    }
  }, { signal });
  // Keys that leave the sidebar end the preview where it started.
  blocks.addEventListener("focusout", (event) => {
    if (event.relatedTarget instanceof Node && !root.contains(event.relatedTarget)) options.cancelPreview();
  }, { signal });

  // A row drags out onto the windows with a mouse or a pen; touch has the row's menu.
  blocks.addEventListener("pointerdown", (down) => {
    if (down.pointerType === "touch" || down.button !== 0) return;
    const row = (down.target as Element).closest<HTMLElement>(".bm-leaf");
    const id = row ? idOf(row) : "";
    if (!row || !id || id.startsWith("workspace:")) return;
    const press = new AbortController();
    const stop = AbortSignal.any([press.signal, signal]);
    window.addEventListener("pointermove", (move) => {
      if (move.pointerId !== down.pointerId || Math.hypot(move.clientX - down.clientX, move.clientY - down.clientY) < DRAG_SLOP) return;
      press.abort();
      options.dragOut(id, row.querySelector(".bm-label")?.textContent ?? "", move);
    }, { signal: stop });
    for (const end of ["pointerup", "pointercancel"] as const) window.addEventListener(end, () => press.abort(), { signal: stop });
  }, { signal });

  const rowMenu = attachRowMenu(blocks, {
    stage: options.core.stage,
    // A host's caption has a menu of its own (Open machine): a tap on it folds, so its other actions live here.
    rowAt: (target) => target.closest<HTMLElement>(".bm-row:not(.bm-subhead), .bm-subhead[data-id], .bm-head") ?? undefined,
    actions: (row) => options.actions(row.classList.contains("bm-head") ? idOf(row) : branchRowId(row) ?? ""),
    anchorOf: (row) => row.matches(".bm-head, .bm-subhead") ? row : row.firstElementChild as HTMLElement,
    labelOf: (row) => row.querySelector(".bm-label, .bm-name"),
  });
  paintWidth();

  return {
    root, toggle, render,
    focus() { const row = rowOf(active) ?? rows()[0]; if (row) keys(row); },
    dispose() {
      life.abort();
      Object.assign(inboxMount, previousInbox);
      inboxWatch.disconnect();
      rowMenu.dispose();
      own.menu?.dispose();
      app.menu?.dispose();
      for (const edge of [...edges, ...scrollEdges]) edge.dispose();
      split.dispose();
      foot.dispose();
    },
  };
}
