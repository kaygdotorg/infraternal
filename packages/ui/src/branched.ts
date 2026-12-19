/** Builds the accessible host/session tree and updates its current-host indicators. */
import { ICON_DETACHED, icon } from "./icons";
import { onDoubleActivate } from "./double-activate";

import { cssPxAll, UI_SIZE_EVENT } from "./ui-scale";
import { triggeredByKeyboard } from "./input-source";
import { EASE_OUT } from "./motion";
/** One selectable leaf or group caption inside a branched sidebar section. */
export interface BranchLeaf {
  id: string;
  label: string;
  glyph?: string;
  /** A semantic line mark. When supplied, session state remains a separate badge. */
  line?: string;
  meta?: string;
  disabled?: boolean;
  /**
   * What the leaf is, for items that live in states (a session is open, detached or exited): drawn by CSS
   * as the leaf's marker in place of the text glyph, so every list of such items marks them the same way.
   */
  state?: "open" | "detached" | "exited";
  /**
   * A leaf that belongs to the row above it that has no depth: a session under its host's caption, or Settings › Mesh › Keys
   * (Keys under Mesh). It is indented one step (`--bm-step`) and its branch hangs from its parent's mark, not from the
   * section's trunk, so the tree shows whose it is (owner, 2026-12-08: "shouldn't shell be indented under hd01?"). The
   * section stays one flat list, so selection, the lit branch and the marker work as for any other leaf.
   */
  depth?: 1;
  /**
   * A caption between groups of leaves inside one section (a host's name above its sessions). It is not selectable, but it
   * is a child of the section like a leaf, with its own branch, and the `depth: 1` leaves after it are its children. A press on a
   * caption that has children folds or unfolds them (owner, 2026-12-08: "Tap folds", D492).
   */
  heading?: boolean;
  /** A quiet note after the label: new output (a dot), or the result of a finished command. */
  mark?: "output" | "ok" | "fail";
  /** What the warm tooltip of the mark says, when the default ("Finished", "Failed", "New output") is not enough. */
  markTip?: string;
  /** The label is a name the person may change by double click, double tap, F2 or the row menu (the tree's `rename` option saves it). */
  renamable?: boolean;
  /** The rename field's accessible name ("Session name"). Default "Host name". */
  renameLabel?: string;
}

/** A section of the tree: its head and the leaves under it. */
export interface BranchSection {
  id: string;
  label: string;
  /** Optional single-colour detected-platform mark (for example, a Simple Icons path). */
  icon?: { path: string; viewBox?: string };
  /** A semantic line mark for this section. */
  line?: string;
  meta?: string;
  live?: boolean;
  open?: boolean;
  disabled?: boolean;
  leaves: BranchLeaf[];
  /** The head opens a place of its own, so it can be pressed with no leaf under it. */
  goes?: boolean;
}

/** What a branched tree needs: the active row, what a press does, renaming, and which captions start folded. */
export interface BranchedOptions {
  active: string;
  onSelect?: (id: string) => void;
  /**
   * Opens the rename field on a renamable row (a double click or double tap, F2, or the row menu's Rename); false when it cannot.
   * The caller owns the field and the saving (the sidebar's is an on-demand module, D188): this tree only knows which rows
   * may be renamed and what gesture starts it.
   */
  openRename?: (row: HTMLElement) => boolean;
  /**
   * The captions drawn folded: their `depth: 1` rows are hidden. A caption with such rows folds and unfolds on a press (a tap, a
   * click, or Return and Space through the caller's keys) and through `setGroupOpen` (owner, 2026-12-08: "Tap folds").
   */
  folded?: ReadonlySet<string>;
  /** Told each time a press on a caption folds or unfolds it, so the caller can keep the state (the sidebar keeps it per device). */
  onFold?: (id: string, open: boolean) => void;
}

/** What a host can ask of a drawn tree: choose a row, fold a section, rename a row, and let go of it. */
export interface BranchedMenu {
  /** `notify` is false only when synchronizing a model update back into the tree. */
  select(id: string, instant?: boolean, notify?: boolean): void;
  /** Opens the rename field on the renamable row with this id (F2 and the row menu; a double click does the same). False when there is none. */
  rename(id: string): boolean;
  /**
   * Folds or unfolds a section from the model, as a press of its head would. `instant` (the default) shows the new shape with no fold
   * animation. Asking for the state it already has changes nothing. A section with no leaves stays shut.
   */
  setOpen(id: string, open: boolean, instant?: boolean): void;
  /**
   * Folds or unfolds a caption's rows (a host's sessions), as a press on the caption does, and tells `onFold`. `instant` shows the
   * new shape at once (a key press, #427); otherwise the rows close with the shared ease-out. A caption with no rows does nothing.
   */
  setGroupOpen(id: string, open: boolean, instant?: boolean): void;
  dispose(): void;
}

/** The id a list row carries (a leaf's button, or a caption that names a thing), for the row menu. */
export const branchRowId = (row: Element): string | undefined => (row as HTMLElement).dataset.id ?? row.querySelector<HTMLElement>(".bm-leaf")?.dataset.id;

const DETACHED_NAME = "Detached";
/** Default warm tooltips for session activity and completion marks. */
const MARK_TIP = { output: "New output", ok: "Finished", fail: "Failed" } as const;
const MARK_NAME ={ output: "new output", ok: "command finished", fail: "command failed" } as const;
const RADIUS = 8;
const STUB = 12;
/** The distance from a section's trunk to a nested trunk, when the stylesheet gives no `--bm-step`. */
const STEP = 43;

/**
 * One row of a section as the branches see it: its centre, the index of the row it hangs from (-1: the section's trunk), and
 * half the height of its mark, where the trunk of its own children starts.
 */
export interface BranchRow { readonly center: number; readonly parent: number; readonly markHalf: number }
const reduced = () => matchMedia("(prefers-reduced-motion: reduce)").matches;

function el<K extends keyof HTMLElementTagNameMap>(tag: K, className: string): HTMLElementTagNameMap[K] {
  const node = document.createElement(tag);
  node.className = className;
  return node;
}

/** Gives every semantic tree mark the same leading cell. */
function lineMark(paths: string, state?: BranchLeaf["state"]): HTMLElement {
  const mark = el("span", "bm-icon bm-line-mark");
  mark.setAttribute("aria-hidden", "true");
  mark.innerHTML = icon(paths);
  if (state) {
    const badge = el("span", "ui-state-dot bm-line-state");
    badge.dataset.state = state;
    mark.append(badge);
  }
  return mark;
}

/** Builds one section of the tree (its header, branch drawing and rows, with a host caption's quiet note where the leaf has one). A `div`: a `section` element may not carry the treeitem role. */
function makeSection(section: BranchSection, folded: ReadonlySet<string>): HTMLElement {
  const root = el("div", "bm-sec");
  root.dataset.id = section.id;
  root.setAttribute("role", "treeitem");
  const open = Boolean(section.open && section.leaves.length);
  root.setAttribute("aria-expanded", String(open));
  root.toggleAttribute("data-open", open);

  const head = el("button", "bm-head");
  head.type = "button";
  head.disabled = section.disabled || (section.leaves.length === 0 && !section.goes);
  head.setAttribute("aria-label", `${section.label}${section.meta ? `, ${section.meta}` : ""}`);
  if (section.live) {
    const dot = el("span", "dot live");
    dot.setAttribute("aria-hidden", "true");
    head.append(dot);
  }
  if (section.line) head.append(lineMark(section.line));
  else if (section.icon) {
    const icon = el("span", "bm-icon");
    icon.setAttribute("aria-hidden", "true");
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", section.icon.viewBox ?? "0 0 24 24");
    const path = document.createElementNS("http://www.w3.org/2000/svg", "path");
    path.setAttribute("d", section.icon.path);
    svg.append(path);
    icon.append(svg);
    head.append(icon);
  }
  const name = el("span", "bm-name");
  name.textContent = section.label;
  const meta = el("span", "bm-meta");
  meta.textContent = section.meta ?? "";
  head.append(name, meta);

  const fold = el("div", "bm-fold");
  const foldInner = el("div", "bm-fold-in");
  const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
  svg.classList.add("bm-branches");
  svg.setAttribute("aria-hidden", "true");
  const dim = document.createElementNS("http://www.w3.org/2000/svg", "g");
  dim.classList.add("bm-dim");
  const lit = document.createElementNS("http://www.w3.org/2000/svg", "path");
  lit.classList.add("bm-lit");
  lit.setAttribute("pathLength", "1");
  svg.append(dim, lit);

  const list = el("ul", "bm-list");
  list.setAttribute("role", "group");
  /** The caption the `depth: 1` rows after it belong to, while there is one. */
  let parent: { caption: HTMLElement; id: string; shut: boolean; count: number } | undefined;
  /** Marks a caption that has rows as foldable, with the count of its rows that it shows when folded. */
  const closeFamily = (): void => {
    if (!parent?.count) return;
    const { caption, shut, count } = parent;
    caption.dataset.foldable = "";
    caption.setAttribute("aria-expanded", String(!shut));
    const hidden = el("span", "bm-meta bm-fold-count");
    hidden.setAttribute("aria-hidden", "true");
    hidden.textContent = String(count);
    caption.append(hidden);
  };
  for (const leaf of section.leaves) {
    if (leaf.heading) {
      closeFamily();
      parent = undefined;
      const caption = el("li", "bm-row bm-subhead");
      if (leaf.id) parent = { caption, id: leaf.id, shut: folded.has(leaf.id), count: 0 };
      // A caption that names a thing (a host) is a row of its own for the row menu (D309): focusable, so the menu key reaches it.
      if (leaf.id) {
        const name = el("span", "bm-label");
        name.textContent = leaf.label;
        if (leaf.line) caption.append(lineMark(leaf.line));
        caption.append(name);
        // A quiet note after the host's name (why it cannot connect), in the same place a leaf's note sits.
        if (leaf.meta) { const note = el("span", "bm-meta"); note.textContent = leaf.meta; caption.append(note); caption.setAttribute("aria-label", `${leaf.label}, ${leaf.meta}`); }
        caption.dataset.id = leaf.id;
        caption.setAttribute("role", "treeitem");
        caption.tabIndex = 0;
        if (leaf.renamable) { caption.dataset.renamable = ""; if (leaf.renameLabel) caption.dataset.renameLabel = leaf.renameLabel; }
      } else {
        caption.textContent = leaf.label;
        caption.setAttribute("role", "presentation");
      }
      list.append(caption);
      continue;
    }
    const row = el("li", "bm-row");
    row.setAttribute("role", "treeitem");
    if (!leaf.depth) { closeFamily(); parent = undefined; }
    else if (parent) {
      // A row of a caption's family: it folds with the caption.
      parent.count += 1;
      row.dataset.parent = parent.id;
      if (parent.shut) row.dataset.folded = "";
    }
    const button = el("button", "bm-leaf");
    button.type = "button";
    button.dataset.id = leaf.id;
    if (leaf.renamable) { button.dataset.renamable = ""; if (leaf.renameLabel) button.dataset.renameLabel = leaf.renameLabel; }
    if (leaf.depth) button.dataset.depth = String(leaf.depth);
    button.disabled = Boolean(leaf.disabled);
    const spoken = [leaf.label, leaf.state, leaf.mark ? MARK_NAME[leaf.mark] : "", leaf.meta].filter(Boolean);
    button.setAttribute("aria-label", spoken.join(", "));
    const glyph = el("span", "glyph");
    if (leaf.state) { glyph.className = "glyph ui-state-dot"; glyph.dataset.state = leaf.state; }
    else glyph.textContent = leaf.glyph ?? "›_";
    const label = el("span", "bm-label");
    label.textContent = leaf.label;
    const leafMeta = el("span", "bm-meta");
    if (leaf.state === "detached") {
      // The note for a detached session is an icon, not the word: the hollow dot already says "not open" and the
      // word took a third of the row. The warm tooltip and the accessible name carry the word (TASTE: icons with tooltips).
      leafMeta.classList.add("is-detached");
      leafMeta.dataset.tip = DETACHED_NAME;
      leafMeta.setAttribute("role", "img");
      leafMeta.setAttribute("aria-label", DETACHED_NAME);
      leafMeta.innerHTML = icon(ICON_DETACHED);
    } else leafMeta.textContent = leaf.meta ?? "";
    button.append(leaf.line ? lineMark(leaf.line, leaf.state) : glyph, label);
    if (leaf.mark) {
      const mark = el("span", "ui-mark");
      mark.dataset.mark = leaf.mark;
      mark.setAttribute("aria-hidden", "true"); // the row's own name already says it (MARK_NAME)
      mark.dataset.tip = leaf.markTip ?? MARK_TIP[leaf.mark]; // an icon without a tooltip is a bug (TASTE)
      button.append(mark);
    }
    button.append(leafMeta);
    row.append(button);
    list.append(row);
  }
  closeFamily();
  foldInner.append(svg, list);
  fold.append(foldInner);
  root.append(head, fold);
  return root;
}

/** The lengths a section's branches are drawn with, in pixels of the section's own box. */
export interface BranchGeometry {
  /** Where the section's trunk runs. */
  readonly x: number;
  /** How far right of the trunk a nested trunk runs (it stands under its parent's mark). */
  readonly step: number;
  /** The curve from a trunk into a row. */
  readonly radius: number;
  /** The straight run after the curve, towards the row. */
  readonly stub: number;
}

/**
 * The branches of one section, as SVG path data. `dim` is every branch in one path (one stroke, so overlapping runs never
 * darken the line); `lit(i)` is the way from the section's trunk to row `i`: through its parent's branch for a nested row.
 * A row's `parent` is the index of an earlier row with no parent; a nested trunk starts just under its parent's mark and
 * ends at its last child's curve, so it never runs past the family it belongs to.
 */
export function branchPaths(rows: readonly BranchRow[], { x, step, radius, stub }: BranchGeometry): { dim: string; lit(index: number): string } {
  const curve = (at: number, center: number): string => `M ${at} ${center - radius} Q ${at} ${center} ${at + radius} ${center} H ${at + radius + stub}`;
  const run = (at: number, from: number, to: number): string => `M ${at} ${from} V ${Math.max(from, to - radius)}`;
  const nested = x + step;
  /** Where a nested trunk starts: just under the parent's mark. */
  const startOf = (parent: BranchRow): number => parent.center + parent.markHalf;
  const top = rows.filter((row) => row.parent < 0);
  const parts: string[] = [];
  if (top.length) parts.push(run(x, 0, top.at(-1)!.center), ...top.map((row) => curve(x, row.center)));
  rows.forEach((row, index) => {
    const children = rows.filter((child) => child.parent === index);
    if (children.length) parts.push(run(nested, startOf(row), children.at(-1)!.center), ...children.map((child) => curve(nested, child.center)));
  });
  return {
    dim: parts.join(" "),
    lit(index) {
      const row = rows[index];
      if (!row) return "";
      const parent = rows[row.parent];
      if (!parent) return `${run(x, 0, row.center)} ${curve(x, row.center)}`;
      return `${run(x, 0, parent.center)} ${curve(x, parent.center)} ${run(nested, startOf(parent), row.center)} ${curve(nested, row.center)}`;
    },
  };
}

/**
 * Builds a tree with a fading trunk, a moving current-host marker, and a drawn-on branch.
 * Identifiers and labels are installed as DOM text/data rather than interpolated HTML.
 */
export function branchedMenu(
  host: HTMLElement,
  sections: BranchSection[],
  opts: BranchedOptions,
): BranchedMenu {
  host.replaceChildren();
  host.classList.add("bm");
  host.setAttribute("role", "tree");
  host.setAttribute("aria-label", "Hosts and sessions");

  // The trunk line itself is drawn by each section (`.bm-sec::before`, see style.css), so it belongs to the content's
  // own boxes and runs exactly to the last row however long the list is. Only the moving marker is a child of the host.
  const markerEl = el("span", "bm-marker");
  markerEl.setAttribute("aria-hidden", "true");
  host.append(markerEl, ...sections.map((section) => makeSection(section, opts.folded ?? new Set())));

  const marker = host.querySelector<HTMLElement>(".bm-marker")!;
  let active = opts.active;
  // The current row is marked as the tree is built, not left to the first layout. That layout waits for the resize observer, so a
  // tree rebuilt by a redraw (the shell rebuilds it whenever its sections change) had no current row for up to a frame: anything
  // reading the tree in that gap, a screen reader or a test, found none (#1133). `aria-current` is state, not geometry, so nothing
  // has to be measured to set it; layout() keeps it in step afterwards.
  for (const leaf of host.querySelectorAll<HTMLElement>(".bm-leaf")) leaf.toggleAttribute("aria-current", leaf.dataset.id === active);
  /** Where the marker stands ("" when it is hidden). */
  let markerAt: string | undefined;
  let disposed = false;

  const drawOn = new WeakMap<SVGPathElement, Animation>();
  // The curve's radius and the stub to the row: `--bm-radius` and `--bm-stub` for a tree with a narrower indent.
  let radius = RADIUS, stub = STUB;
  /** The tree's lengths, resolved once per UI size: resolving one puts a probe in the page and lays it out. */
  let lengths: { x: number; step: number } | undefined;
  /** What each section was last drawn from: a layout that changes nothing writes nothing (a sidebar drag asks once per frame). */
  const drawnFrom = new WeakMap<HTMLElement, string>();

  /**
   * Two passes, so the browser lays out once: every measurement first (heights, row offsets, the branch's x), then every
   * write (svg sizes, paths, classes, the marker). Interleaving a write before the next section's reads forced a layout per
   * section and per leaf.
   */
  function layout(animate: boolean): void {
    if (disposed) return;
    const sections = [...host.querySelectorAll<HTMLElement>(".bm-sec")].map((section) => {
      const list = section.querySelector<HTMLElement>("ul")!;
      if (!lengths) {
        const [r, st, x, step] = cssPxAll(list, [["--bm-radius", RADIUS], ["--bm-stub", STUB], ["--bm-x", 0], ["--bm-step", STEP]]);
        radius = r!; stub = st!; lengths = { x: x!, step: step! };
      }
      // A folded row is not drawn: its caption's trunk ends at the caption.
      const all = [...list.children] as HTMLElement[];
      const items = all.filter((item) => !item.hasAttribute("data-folded"));
      // A nested leaf hangs from the last row before it that is not nested (its host's caption, or its parent leaf).
      let parent = -1;
      const rows: BranchRow[] = items.map((item, index) => {
        const nested = parent >= 0 && item.querySelector(".bm-leaf[data-depth]") !== null;
        if (!nested) parent = index;
        const mark = nested ? null : item.querySelector<HTMLElement>(".bm-line-mark, .bm-icon, .glyph");
        return { center: item.offsetTop + item.offsetHeight / 2, parent: nested ? parent : -1, markHalf: mark ? mark.offsetHeight / 2 : radius };
      });
      // The way to a row hidden in a folded caption is lit to the caption, so the tree still says where it is.
      const activeItem = all.find((item) => item.querySelector<HTMLElement>(".bm-leaf")?.dataset.id === active);
      const shown = activeItem?.hasAttribute("data-folded") ? items.find((item) => item.dataset.id === activeItem.dataset.parent) : activeItem;
      const ids = items.map((item) => (item === shown ? active : undefined));
      return { section, leaves: [...list.querySelectorAll<HTMLElement>(".bm-leaf")], ids, rows, height: list.offsetHeight };
    });
    const heads = host.querySelectorAll<HTMLElement>(".bm-sec .bm-head");
    // A section is the head's offset parent (it draws a piece of the trunk), so the head's top is relative to it.
    const headMetrics = [...heads].map((head) => ({ head, top: head.offsetTop + (head.offsetParent as HTMLElement).offsetTop, height: head.offsetHeight }));
    const markerHeight = marker.offsetHeight;
    const geometry: BranchGeometry = { ...lengths!, radius, stub };

    for (const { section, leaves, ids, rows, height } of sections) {
      const svg = section.querySelector<SVGSVGElement>(".bm-branches")!;
      const dim = svg.querySelector<SVGGElement>(".bm-dim")!;
      const lit = svg.querySelector<SVGPathElement>(".bm-lit")!;
      const from = JSON.stringify([height, geometry, active, rows]);
      if (drawnFrom.get(section) === from) continue;
      drawnFrom.set(section, from);
      const paths = branchPaths(rows, geometry);
      // The box ends where the drawing ends (and the stroke's half width), so the tree's width does not matter to it.
      const reach = rows.some((row) => row.parent >= 0) ? geometry.x + geometry.step : geometry.x;
      svg.setAttribute("width", String(Math.ceil(reach + radius + stub + 2)));
      svg.setAttribute("height", String(height));
      // One path for the whole group: a stroke is composited once however much its subpaths overlap. One path per leaf,
      // each running from the top, stacked their translucent strokes, so the line was opaque at the top of a long list
      // and faded toward its end. Each trunk's vertical run is drawn once, to its last connector; each row adds only its curve.
      const dimPath = document.createElementNS("http://www.w3.org/2000/svg", "path");
      dimPath.setAttribute("d", paths.dim);
      dim.replaceChildren(dimPath);
      const mine = ids.findIndex((id) => id !== undefined && id === active);
      lit.style.transition = animate && !reduced() ? `opacity 150ms ${EASE_OUT}` : "none";
      // Cancelling by handle: `getAnimations()` flushes style for the whole document.
      if (animate) { drawOn.get(lit)?.cancel(); drawOn.delete(lit); }
      if (mine >= 0) {
        lit.setAttribute("d", paths.lit(mine));
        // The owner approved paint-based draw-on for this small, rarely changed tree.
        if (animate && !reduced()) drawOn.set(lit, lit.animate(
          [{ strokeDashoffset: 1 }, { strokeDashoffset: 0 }],
          { duration: 300, easing: EASE_OUT, fill: "both" },
        ));
        lit.style.opacity = "1";
      } else {
        lit.style.opacity = "0";
      }
      for (const leaf of leaves) leaf.toggleAttribute("aria-current", leaf.dataset.id === active);
      section.classList.toggle("is-current", mine >= 0);
    }

    // The current section changed above; its head is the marker's row (positions were read before).
    const current = sections.find(({ section }) => section.classList.contains("is-current"));
    const currentHead = current ? headMetrics.find(({ head }) => head.parentElement === current.section) : undefined;
    const at = currentHead ? `translateY(${Math.round(currentHead.top + (currentHead.height - markerHeight) / 2)}px)` : "";
    if (at === markerAt) return;
    markerAt = at;
    marker.style.opacity = currentHead ? "1" : "0";
    if (currentHead) {
      marker.style.transition = animate && !reduced() ? `transform 280ms ${EASE_OUT}` : "none";
      marker.style.transform = at;
    }
  }

  /** The one place a section's fold is written: the two attributes, and whether the fold plays. */
  const fold = (section: HTMLElement, open: boolean, instant: boolean): void => {
    section.toggleAttribute("data-open", open);
    section.setAttribute("aria-expanded", String(open));
    section.classList.toggle("no-motion", instant);
  };
  /** The one place a caption's fold is written: its state, its rows, and whether the rows move. */
  const foldGroup = (caption: HTMLElement, open: boolean, instant: boolean): void => {
    caption.setAttribute("aria-expanded", String(open));
    const rows = [...caption.parentElement!.children].filter((row): row is HTMLElement => (row as HTMLElement).dataset.parent === caption.dataset.id);
    for (const row of rows) {
      row.classList.toggle("no-motion", instant);
      row.toggleAttribute("data-folded", !open);
    }
    if (instant) requestAnimationFrame(() => { for (const row of rows) row.classList.remove("no-motion"); });
    // The branches drop the hidden rows at once; the observer redraws them again as the rows open.
    layout(false);
  };
  const captionOf = (id: string): HTMLElement | undefined =>
    [...host.querySelectorAll<HTMLElement>(".bm-subhead[data-foldable]")].find((caption) => caption.dataset.id === id);
  const onClick = (event: MouseEvent): void => {
    const target = event.target;
    if (!(target instanceof Element)) return;
    const caption = target.closest<HTMLElement>(".bm-subhead[data-foldable]");
    // A press in a rename field or a row question inside the caption is that control's, not a fold.
    if (caption && !target.closest("input, button, .ui-row-ask")) {
      const open = caption.getAttribute("aria-expanded") !== "true";
      foldGroup(caption, open, event.detail === 0);
      opts.onFold?.(caption.dataset.id!, open);
      return;
    }
    const leaf = target.closest<HTMLButtonElement>(".bm-leaf");
    if (leaf && !leaf.disabled && leaf.dataset.id) {
      api.select(leaf.dataset.id, event.detail === 0);
      return;
    }
    const head = target.closest<HTMLButtonElement>(".bm-head");
    if (!head || head.disabled) return;
    const section = head.parentElement!;
    fold(section, !section.hasAttribute("data-open"), event.detail === 0);
  };
  host.addEventListener("click", onClick);

  // Renaming in place: a double click or double tap on a renamable row's name, F2 or the row menu on the focused row. The
  // click that comes first still selects the leaf (a single click keeps its meaning); the field is placed over the name,
  // never inside the button. A row is a leaf (its button) or a caption that names a host.
  const renamableOf = (from: Element | null): HTMLElement | undefined => from?.closest<HTMLElement>("[data-renamable][data-id]") ?? undefined;
  const leafOf = (event: Event): HTMLElement | undefined => (event.target instanceof Element ? renamableOf(event.target) : undefined);
  const abort = new AbortController();
  if (opts.openRename) {
    // The key is the first press's row id: the tree is rebuilt, and re-sorted, between the two presses.
    onDoubleActivate(host, (event, key) => {
      const row = typeof key === "string" ? [...host.querySelectorAll<HTMLElement>("[data-renamable][data-id]")].find((n) => n.dataset.id === key) : leafOf(event);
      if (row) opts.openRename!(row);
    }, abort.signal, (event) => leafOf(event)?.dataset.id); // by id: the tree is rebuilt between the two taps, its buttons are new
  }

  // Observe folds as well as the host so branch geometry stays aligned after a fold toggles.
  // Only heights move the branches (rows do not wrap): a drag of the sidebar's edge, which changes widths alone, draws nothing.
  const heights = new WeakMap<Element, number>();
  const observer = new ResizeObserver((entries) => {
    let moved = false;
    for (const { target, contentRect } of entries) {
      if (heights.get(target) === contentRect.height) continue;
      heights.set(target, contentRect.height);
      moved = true;
    }
    if (moved) layout(false);
  });
  window.addEventListener(UI_SIZE_EVENT, () => { lengths = undefined; }, { signal: abort.signal });
  observer.observe(host);
  for (const fold of host.querySelectorAll<HTMLElement>(".bm-fold")) observer.observe(fold);

  const api: BranchedMenu = {
    select(id, instant = false, notify = true) {
      // Choosing what is already chosen moves nothing: the branch and the marker stand where they were drawn, and a fold that changed
      // since is redrawn by the resize observer below. The shell asks on every redraw, and each ask read the geometry of every row.
      if (id !== active) {
        active = id;
        // A key moves the marker and draws the branch with no animation, whatever the caller passed (#427, TASTE).
        layout(!(instant || triggeredByKeyboard()));
      }
      if (notify) opts.onSelect?.(id);
    },
    setOpen(id, open, instant = true) {
      const section = [...host.querySelectorAll<HTMLElement>(".bm-sec")].find((part) => part.dataset.id === id);
      if (!section) return;
      const shape = open && Boolean(section.querySelector(".bm-leaf"));
      if (section.hasAttribute("data-open") === shape) return;
      fold(section, shape, instant);
      // The resize observer redraws the branch for the new height. An instant fold ends its "no motion" with the frame, so a later
      // press plays as usual.
      if (instant) requestAnimationFrame(() => section.classList.remove("no-motion"));
    },
    setGroupOpen(id, open, instant = false) {
      const caption = captionOf(id);
      if (!caption || (caption.getAttribute("aria-expanded") === "true") === open) return;
      foldGroup(caption, open, instant);
      opts.onFold?.(id, open);
    },
    rename(id) {
      const row = [...host.querySelectorAll<HTMLElement>("[data-renamable][data-id]")].find((n) => n.dataset.id === id);
      return row ? opts.openRename?.(row) ?? false : false;
    },
    dispose() {
      disposed = true;
      observer.disconnect();
      host.removeEventListener("click", onClick);
      abort.abort();
    },
  };
  // No first layout here: the observer above reports the host after the browser's own layout and before paint, so the
  // first measurement costs no extra forced layout inside the mount task.
  return api;
}
