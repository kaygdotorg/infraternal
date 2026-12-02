// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Quick Terminal (J1575, J1635, #691, D418, D423, D428): ONE floating card that follows you across sections and
 * workspaces, above the columns (`--z-overlay`, `ui-overlay-surface`), so the columns behind it never move or squeeze.
 *
 * What it does (owner decision D428, replacing the drawer, the visor and the earlier PiP):
 * - It drags by its header and resizes from all eight edges and corners, between a smallest and a largest size, and it
 *   never leaves the screen (`floating-rect.ts`). It remembers its place and size for each device class and arrangement.
 * - Only one terminal shows at a time; the title pill switches between sessions (no tabs).
 * - It docks three ways: the Dock button, a key (`dock()`), or dragging its header to a column edge, where the window row
 *   draws the same drop preview a window drag draws. In each case the card morphs into the tile it becomes.
 * - It morphs OUT of the search palette: the card's own frame starts as the palette's frame (same box, radius and fill)
 *   and grows into the card while the palette's rows, a counter-scaled copy, fade out and the terminal fades in.
 * - On a phone the card does not fit, so it is a near-full-height sheet that comes in from the right edge and follows the
 *   finger (`peek` and `settle`), and goes away the same way.
 *
 * Motion and battery (TASTE §3, D422):
 * - One `Spring` (an ease-out curve of at most 240 ms) drives everything; it only runs while something moves. A drag
 *   writes `transform` only; a resize writes the size once per pointer event. Nothing runs at rest.
 * - A keyboard toggle is instant; a pointer, touch or morph move animates. Reduced motion is a crossfade, never a slide.
 * - A hidden card's stream sleeps after 10 seconds: ONE timer, set when the card hides and cleared when it shows.
 */
import { ICONS } from "./icons";
import { Spring } from "./spring";
import { openWindowMenu } from "./window-menu.on-demand";
import { clampRect, limitsFor, moveRect, readRect, rectKey, rectOfShare, resizeRect, shareOf, writeRect, type Bounds, type Edge8, type Rect, type RectLimits } from "./floating-rect";

/** One terminal session that can be shown in the card's title-pill switcher (no tabs). */
export interface FollowSession {
  ref: string;
  host: string;
  name: string;
  /** The machine's operating system mark (SVG markup), shown in the title instead of the generic terminal mark. */
  iconMarkup?: string;
}

/** Mounted terminal body returned by the host so the card stays agnostic to mock vs live PTY. */
export interface FollowBodyHandle {
  readonly root: HTMLElement;
  focus(): void;
  setCapturing(capturing: boolean): void;
  dispose(): void;
}

/** Where a card grows out of (the search palette) or shrinks into (a tile): its box on screen and a copy of what it showed. */
export interface MorphAnchor {
  /** The box in viewport pixels. */
  box: { left: number; top: number; width: number; height: number };
  /** Corner radius of the anchor in pixels, so the frame's corners meet it. */
  radius: number;
  /** A copy of the anchor's content (the palette's rows) that fades out as the card grows; placed at the anchor's size. */
  ghost?: HTMLElement;
}

/** Host callbacks required by {@link createFollowTerminal}. */
export interface FollowTerminalHost {
  stage: HTMLElement;
  phone(): boolean;
  sessions(): readonly FollowSession[];
  mountBody(ref: string, capturing: boolean): FollowBodyHandle;
  /**
   * Docks the terminal as a window: beside the focused one, or at `landing` (what a window drag drops on). Returns the
   * new window's id so the card can fly into its tile, or undefined when no tile can be shown.
   */
  onDock(ref: string, landing?: object): string | undefined;
  /** The box of a window's tile on screen once the dock has been laid out, or undefined. */
  tileBox(windowId: string): { left: number; top: number; width: number; height: number; radius: number } | undefined;
  /** Starts the window row's drop preview for a header drag, so a column edge shows where the card would dock. */
  beginDockDrag(ref: string, label: string, event: PointerEvent): void;
  onCopyLink(ref: string): void;
  /** The bottom edge of what a phone sheet must keep clear (the floating bar), in pixels from the stage's bottom. */
  phoneBottom?(): number;
  onStateChange?(state: FollowTerminalState): void;
}

/** Observable state of the Quick Terminal for deep links and checks. */
export interface FollowTerminalState {
  open: boolean;
  ref: string;
  capturing: boolean;
  stream: "live" | "sleeping";
  /** The card's box in stage pixels (a phone sheet reports the box it has now). */
  rect: Rect;
}

/** Handle returned by {@link createFollowTerminal}. */
export interface FollowTerminal {
  readonly root: HTMLElement;
  readonly panel: HTMLElement;
  /** Shows the card, on `ref` or on the last session. A `from` anchor makes it grow out of that box. */
  open(ref?: string, source?: "pointer" | "keyboard", from?: MorphAnchor): void;
  close(source?: "pointer" | "keyboard"): void;
  toggle(source?: "pointer" | "keyboard"): void;
  /** Docks the open card as a window (at `landing` when a drag chose a place) and morphs it into the tile. */
  dock(landing?: object, source?: "pointer" | "keyboard"): void;
  /** Phone: follows a finger dragging in from the right edge; `progress` is 0 (closed) to 1 (fully open). */
  peek(progress: number): void;
  /** Phone: ends a `peek` or a drag-out by opening or closing from where it is, carrying the finger's speed (px per ms). */
  settle(open: boolean, velocity?: number): void;
  state(): FollowTerminalState;
  dispose(): void;
}

/** SVG paths on the shared 24 px grid for the card's actions. */
const FOLLOW_GLYPH = {
  terminal: '<path d="M5 8l4.5 4L5 16M12 16h7"/>',
  chevronDown: '<path d="m7 10 5 5 5-5"/>',
  keys: '<rect x="3" y="6" width="18" height="12" rx="3"/><path d="M7 10h.01M11 10h.01M15 10h.01M8 14h8"/>',
  dock: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><path d="M13 4.5v15"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l2.8-2.8a4 4 0 0 0-5.7-5.7L11.5 6.8"/><path d="M14 10a4 4 0 0 0-5.7 0l-2.8 2.8a4 4 0 0 0 5.7 5.7l1.3-1.3"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
} as const;

/** Delay in milliseconds before a hidden card puts its stream to sleep. */
const SLEEP_DELAY_MS = 10_000;
/** The smallest and the default size of the card, the room it keeps from the screen's border, and how far a header press travels before it is a drag. */
const MIN_W = 340, MIN_H = 220, DEFAULT_W = 720, DEFAULT_H = 440, MARGIN = 8, DRAG_SLOP = 4;
/** The eight handles on the card's border; the shared `.ui-window-resize` styles give each its cursor and hit strip. */
const EDGES: readonly Edge8[] = ["n", "e", "s", "w", "ne", "nw", "se", "sw"];
/** The share of a morph at which the content starts to appear and is fully there (the frame leads, the content follows). */
const CONTENT_FROM = 0.3, CONTENT_TO = 0.75;

/** Creates an SVG icon element on the shared 24 px grid. */
function makeIcon(path: string): string {
  return `<svg viewBox="0 0 24 24" aria-hidden="true">${path}</svg>`;
}

/** Creates a compact icon button with a warm tooltip and accessible label. */
function actionButton(label: string, path: string, onClick: (event: MouseEvent) => void): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "ui-window-action ui-follow-action";
  button.setAttribute("aria-label", label);
  button.dataset.tip = label;
  button.innerHTML = makeIcon(path);
  button.addEventListener("click", onClick);
  return button;
}

/** A value held between 0 and 1. */
const unit = (value: number): number => Math.max(0, Math.min(1, value));
/** Linear blend of two numbers. */
const mix = (from: number, to: number, p: number): number => from + (to - from) * p;

/**
 * Builds the Quick Terminal.
 * Append `root` inside the app shell root (sibling of `.sh-main`) so it floats in `--z-overlay` across section switches.
 */
export function createFollowTerminal(host: FollowTerminalHost): FollowTerminal {
  const root = document.createElement("div");
  root.className = "ui-follow-root";
  root.dataset.open = "false";
  root.dataset.stream = "sleeping";
  root.hidden = true;
  root.inert = true;

  const panel = document.createElement("section");
  panel.className = "ui-follow-panel ui-overlay-surface";
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-label", "Quick terminal");

  // The content sits in one layer that is counter-scaled while the frame morphs, so the text never stretches.
  const inner = document.createElement("div");
  inner.className = "ui-follow-inner";

  const head = document.createElement("header");
  head.className = "ui-follow-head";
  const pill = document.createElement("button");
  pill.type = "button";
  pill.className = "ui-window-pill ui-follow-pill";
  pill.setAttribute("aria-haspopup", "menu");
  pill.setAttribute("aria-expanded", "false");
  pill.dataset.tip = "Switch terminal session";
  const pillMark = document.createElement("span");
  pillMark.className = "ui-window-mark ui-follow-mark";
  pillMark.innerHTML = makeIcon(FOLLOW_GLYPH.terminal);
  const pillLabel = document.createElement("span");
  pillLabel.className = "ui-window-title ui-follow-title";
  const pillChevron = document.createElement("span");
  pillChevron.className = "ui-follow-chevron";
  pillChevron.innerHTML = makeIcon(FOLLOW_GLYPH.chevronDown);
  pill.append(pillMark, pillLabel, pillChevron);
  const actions = document.createElement("div");
  actions.className = "ui-window-actions ui-follow-actions";

  let isOpen = false;
  let capturing = false;
  let stream: "live" | "sleeping" = "sleeping";
  let currentRef = host.sessions()[0]?.ref ?? "";
  let body: FollowBodyHandle | undefined;
  let sleepTimer = 0;
  let previousFocus: HTMLElement | null = null;
  /** The card's box in the root's pixels (the phone sheet takes its box from the style sheet instead). */
  let rect: Rect = { x: 0, y: 0, w: DEFAULT_W, h: DEFAULT_H };
  /** What the card grows out of or flies into, while a morph runs; its box is in root pixels. */
  let anchor: { box: Rect; radius: number; ghost?: HTMLElement } | undefined;
  /** The phone sheet's finger offset in pixels (0 = at rest); a drag out of the screen adds to it. */
  let sheetOffset = 0;
  /** True while a finger drags the sheet in or out: the position follows the finger, not the spring. */
  let fingerDown = false;

  const reducedMotion = (): boolean => matchMedia("(prefers-reduced-motion: reduce)").matches;
  const isSheet = (): boolean => host.phone();
  const bounds = (): Bounds => { const b = root.getBoundingClientRect(); return { w: b.width || window.innerWidth, h: b.height || window.innerHeight }; };
  const limits = (): RectLimits => limitsFor(bounds(), MIN_W, MIN_H, MARGIN);
  /** The arrangement the remembered box belongs to: a narrow window and a wide one remember their own. */
  const storeKey = (): string => rectKey(isSheet() ? "phone" : "desktop", bounds().w < 1000 ? "compact" : "wide");

  const emit = (): void => {
    root.dataset.open = String(isOpen);
    root.dataset.stream = stream;
    host.onStateChange?.(state());
  };
  const state = (): FollowTerminalState => ({ open: isOpen, ref: currentRef, capturing, stream, rect: isSheet() ? boxOfPanel() : { ...rect } });
  const boxOfPanel = (): Rect => { const r = panel.getBoundingClientRect(), o = root.getBoundingClientRect(); return { x: r.left - o.left, y: r.top - o.top, w: r.width, h: r.height }; };

  const sessionFor = (ref: string): FollowSession =>
    host.sessions().find((s) => s.ref === ref) ?? { ref, host: ref.split("/")[0] ?? "host", name: ref.split("/")[1] ?? "shell" };

  const updateTitle = (): void => {
    const s = sessionFor(currentRef);
    // One title pill format: the machine, then the session after an arrow (a narrow phone shows the machine alone).
    pillLabel.replaceChildren(document.createTextNode(s.host), Object.assign(document.createElement("span"), { className: "ui-follow-session", textContent: ` → ${s.name}` }));
    pillMark.innerHTML = s.iconMarkup ?? makeIcon(FOLLOW_GLYPH.terminal);
    pill.setAttribute("aria-label", `Switch session, current ${s.host} ${s.name}`);
  };

  const bodySlot = document.createElement("div");
  bodySlot.className = "ui-follow-body";

  const mountSession = (ref: string): void => {
    if (body && currentRef === ref) return;
    body?.dispose();
    currentRef = ref;
    body = host.mountBody(ref, capturing);
    bodySlot.replaceChildren(body.root);
    updateTitle();
  };

  const keysBtn = actionButton("Send all keys to this terminal", FOLLOW_GLYPH.keys, () => {
    capturing = !capturing;
    keysBtn.setAttribute("aria-pressed", String(capturing));
    keysBtn.dataset.active = capturing ? "true" : "false";
    keysBtn.dataset.tip = capturing ? "Stop sending all keys" : "Send all keys to this terminal";
    body?.setCapturing(capturing);
    emit();
  });
  keysBtn.setAttribute("aria-pressed", "false");
  const dockBtn = actionButton("Dock here", FOLLOW_GLYPH.dock, (event) => dock(undefined, event.detail ? "pointer" : "keyboard"));
  const moreBtn = actionButton("More actions", ICONS.more, (event) => {
    moreBtn.setAttribute("aria-expanded", "true");
    openWindowMenu(host.stage, moreBtn, [
      ...(host.phone() ? [{ id: "keys", label: capturing ? "Stop sending all keys" : "Send all keys", icon: FOLLOW_GLYPH.keys, run: () => keysBtn.click() }] : []),
      { id: "link", label: "Copy link", icon: FOLLOW_GLYPH.link, run: () => host.onCopyLink(currentRef) },
    ], event.detail ? "pointer" : "keyboard", () => moreBtn.setAttribute("aria-expanded", "false"), { label: "Quick terminal", align: "end", hug: true });
  });
  moreBtn.setAttribute("aria-haspopup", "menu");
  moreBtn.setAttribute("aria-expanded", "false");
  const closeBtn = actionButton("Close quick terminal", ICONS.close, (event) => close(event.detail ? "pointer" : "keyboard"));
  actions.append(keysBtn, dockBtn, moreBtn, closeBtn);
  head.append(pill, actions);

  // The session switcher: one card, one terminal at a time.
  pill.addEventListener("click", (event) => {
    pill.setAttribute("aria-expanded", "true");
    const items = host.sessions().map((s) => ({
      id: s.ref,
      label: `${s.host} → ${s.name}`,
      icon: s.ref === currentRef ? FOLLOW_GLYPH.check : FOLLOW_GLYPH.terminal,
      run: () => { mountSession(s.ref); body?.focus(); emit(); },
    }));
    openWindowMenu(host.stage, pill, items, event.detail ? "pointer" : "keyboard", () => pill.setAttribute("aria-expanded", "false"), { label: "Sessions", align: "start", hug: true });
  });

  inner.append(head, bodySlot);
  panel.append(inner);
  // The eight resize handles: invisible hit strips with the platform cursors (shared `.ui-window-resize` styles).
  const handles = EDGES.map((edge) => {
    const handle = document.createElement("div");
    handle.className = "ui-window-resize ui-follow-resize";
    handle.dataset.edge = edge;
    handle.setAttribute("aria-hidden", "true");
    return handle;
  });
  panel.append(...handles);
  root.append(panel);

  /**
   * One transparent layer under the card while it is dragged or resized, so nothing under the pointer reacts (no hover, no
   * click, no cursor change). The pointer is captured by the header or the handle anyway; this layer only stops the page
   * behind from being restyled. It replaces a root attribute whose selector restyled every element of the page.
   */
  const shield = document.createElement("div");
  shield.className = "ui-follow-shield";
  shield.setAttribute("aria-hidden", "true");
  shield.hidden = true;
  root.prepend(shield);

  // ---- Placing the card ---------------------------------------------------------------------------------------------
  /** Where the card stands: the remembered box (held to the limits), or the default at the stage's lower right. */
  const placeFromStore = (): void => {
    const b = bounds(), l = limits();
    const share = readRect(storeKey());
    rect = share ? rectOfShare(share, b, l) : clampRect({ x: b.w - DEFAULT_W - 24, y: b.h - DEFAULT_H - 24, w: DEFAULT_W, h: DEFAULT_H }, b, l);
  };
  const remember = (): void => { if (!isSheet()) writeRect(storeKey(), shareOf(rect, bounds())); };

  /**
   * Draws the card for a progress `p` (0 hidden, 1 shown). Without an anchor it fades and rises a little; with one, the
   * frame is the anchor's box blended to the card's box, with its corners meeting the anchor's, and the content follows it.
   */
  const draw = (p: number): void => {
    const clamped = unit(p);
    const reduce = reducedMotion();
    // At rest the card is its plain self: the anchor (the palette's box and its copy) has done its work.
    if (anchor && isOpen && clamped >= 1) clearAnchor();
    let opacity = clamped, innerOpacity = 1, ghostOpacity = 0;
    if (isSheet()) {
      // The sheet comes in from the right edge; a finger moves it directly (sheetOffset), the spring moves it otherwise.
      const travel = (1 - clamped) * 100;
      panel.style.transform = reduce ? "none" : `translate3d(calc(${travel.toFixed(3)}% + ${sheetOffset}px), 0, 0)`;
      opacity = reduce ? clamped : 0.35 + 0.65 * clamped;
      panel.style.borderRadius = "";
      inner.style.transform = "";
    } else if (anchor && !reduce) {
      const a = anchor.box, w = mix(a.w, rect.w, clamped), h = mix(a.h, rect.h, clamped);
      const x = mix(a.x, rect.x, clamped), y = mix(a.y, rect.y, clamped);
      const sx = w / rect.w, sy = h / rect.h;
      const radius = mix(anchor.radius, radiusPx, clamped);
      panel.style.transform = `translate3d(${x.toFixed(2)}px, ${y.toFixed(2)}px, 0) scale(${sx.toFixed(4)}, ${sy.toFixed(4)})`;
      // A scaled frame stretches its corners: the radius is divided by the scale so on screen they stay round.
      panel.style.borderRadius = `${(radius / sx).toFixed(2)}px / ${(radius / sy).toFixed(2)}px`;
      inner.style.transform = `scale(${(1 / sx).toFixed(4)}, ${(1 / sy).toFixed(4)})`;
      if (anchor.ghost) anchor.ghost.style.transform = inner.style.transform;
      opacity = 1;
      innerOpacity = unit((clamped - CONTENT_FROM) / (CONTENT_TO - CONTENT_FROM));
      ghostOpacity = 1 - unit(clamped / CONTENT_TO);
    } else if (anchor) {
      // Reduced motion: the card stays at its own box and the anchor's content crossfades into the terminal.
      panel.style.transform = `translate(${Math.round(rect.x)}px, ${Math.round(rect.y)}px)`;
      panel.style.borderRadius = "";
      inner.style.transform = "";
      opacity = 1;
      innerOpacity = clamped;
      ghostOpacity = 1 - clamped;
    } else {
      // A card with nothing to grow from: a small rise and scale (never from nothing), or only a fade for reduced motion.
      // At rest it is on whole pixels with no scale, so its text is as sharp as a window's.
      panel.style.transform = reduce || clamped >= 1 ? `translate(${Math.round(rect.x)}px, ${Math.round(rect.y)}px)` : `translate3d(${rect.x}px, ${(rect.y + (1 - clamped) * 8).toFixed(2)}px, 0) scale(${(0.97 + 0.03 * clamped).toFixed(4)})`;
      panel.style.borderRadius = "";
      inner.style.transform = "";
    }
    panel.style.opacity = String(anchor && !reduce ? Math.min(1, clamped * 4) : opacity);
    inner.style.opacity = String(innerOpacity);
    if (anchor?.ghost) anchor.ghost.style.opacity = String(ghostOpacity);
    if (!isOpen && clamped <= 0.001) hide();
  };
  /** The card's own corner radius in pixels, read from the style sheet each time the card opens (the UI size changes it). */
  let radiusPx = 18;

  /** Starts the one timer that drops a hidden card's terminal, so a card that is not used holds no stream. */
  const scheduleSleep = (): void => {
    body?.setCapturing(false);
    clearTimeout(sleepTimer);
    sleepTimer = window.setTimeout(() => {
      sleepTimer = 0;
      if (isOpen || fingerDown) return;
      body?.dispose();
      body = undefined;
      bodySlot.replaceChildren();
      stream = "sleeping";
      emit();
    }, SLEEP_DELAY_MS);
  };
  /** The session to show: the one asked for, else the last one, else the first. Nothing when it no longer exists. */
  const choose = (ref?: string): string | undefined => {
    const sessions = host.sessions();
    const next = ref ?? (sessions.some((session) => session.ref === currentRef) ? currentRef : sessions[0]?.ref);
    return next !== undefined && sessions.some((session) => session.ref === next) ? next : undefined;
  };

  /** Hides the card for good: nothing in it is reachable or running, and an anchor's copy is gone. */
  const hide = (): void => {
    root.hidden = true;
    root.inert = true;
    panel.style.willChange = "auto";
    clearAnchor();
    // Only a card that was running starts the sleep timer; the card built at page load has nothing to put to sleep.
    if (stream === "live") scheduleSleep();
  };
  const clearAnchor = (): void => { anchor?.ghost?.remove(); anchor = undefined; };
  const setAnchor = (from: MorphAnchor | undefined): void => {
    clearAnchor();
    if (!from) return;
    const o = root.getBoundingClientRect();
    anchor = { box: { x: from.box.left - o.left, y: from.box.top - o.top, w: Math.max(1, from.box.width), h: Math.max(1, from.box.height) }, radius: from.radius, ...(from.ghost ? { ghost: from.ghost } : {}) };
    if (from.ghost) {
      // The copy keeps the anchor's own size at the frame's top left; draw() counter-scales it like the content layer.
      from.ghost.classList.add("ui-follow-ghost");
      from.ghost.style.width = `${from.box.width}px`;
      from.ghost.style.height = `${from.box.height}px`;
      panel.append(from.ghost);
    }
  };

  const spring = new Spring(0, draw, { visualDuration: 0.24 });

  // ---- Opening, closing, sleeping -----------------------------------------------------------------------------------
  const open = (ref?: string, source: "pointer" | "keyboard" = "pointer", from?: MorphAnchor): void => {
    const next = choose(ref);
    if (next === undefined) return;
    clearTimeout(sleepTimer);
    sleepTimer = 0;
    stream = "live";
    if (!isOpen && document.activeElement instanceof HTMLElement && !root.contains(document.activeElement)) previousFocus = document.activeElement;
    mountSession(next);
    body?.setCapturing(capturing);
    isOpen = true;
    root.hidden = false;
    root.inert = false;
    root.dataset.sheet = String(isSheet());
    panel.style.borderRadius = "";
    radiusPx = parseFloat(getComputedStyle(panel).borderTopLeftRadius) || 18;
    if (!isSheet()) placeFromStore();
    setAnchor(isSheet() ? undefined : from);
    sheetOffset = 0;
    panel.style.willChange = "transform, opacity";
    applySize();
    // A morph out of the palette plays for every open (D428 names it); other keyboard opens are instant.
    const instant = source === "keyboard" && !from;
    spring.configure({ visualDuration: reducedMotion() ? 0.12 : 0.24 });
    if (spring.value >= 1) spring.value = 0;
    // The first painted frame is already the start of the motion (the anchor's box, or a small rise), never the unstyled card.
    if (!instant) draw(spring.value);
    spring.set(1, instant);
    emit();
    body?.focus();
  };

  const close = (source: "pointer" | "keyboard" = "pointer"): void => {
    if (!isOpen) return;
    isOpen = false;
    // Leaving is shorter than arriving, and a keyboard close is instant.
    spring.configure({ visualDuration: reducedMotion() ? 0.12 : 0.18 });
    spring.set(0, source === "keyboard");
    emit();
    if (previousFocus?.isConnected) previousFocus.focus({ preventScroll: true });
    previousFocus = null;
  };

  const toggle = (source: "pointer" | "keyboard" = "pointer"): void => { if (isOpen) close(source); else open(undefined, source); };

  /** Writes the box's size and place (desktop) after it was placed, resized or the window changed. */
  const applySize = (): void => {
    if (isSheet()) { panel.style.width = ""; panel.style.height = ""; return; }
    panel.style.width = `${Math.round(rect.w)}px`;
    panel.style.height = `${Math.round(rect.h)}px`;
    if (!anchor && spring.value >= 1) draw(1);
  };

  // ---- Dragging by the header, with the window row's drop preview at a column edge ---------------------------------
  head.addEventListener("pointerdown", (event) => {
    if (isSheet() || event.button !== 0 || !isOpen || (event.target as Element).closest("button")) return;
    event.preventDefault();
    head.setPointerCapture(event.pointerId);
    const startX = event.clientX, startY = event.clientY, from = { ...rect }, b = bounds(), l = limits();
    let moved = false;
    const onMove = (move: PointerEvent): void => {
      const dx = move.clientX - startX, dy = move.clientY - startY;
      if (!moved) {
        if (Math.hypot(dx, dy) < DRAG_SLOP) return;
        moved = true;
        // The row shows where the card would dock when the pointer is at a column edge; the same drop preview a window gets.
        // It measures the page, so it comes before this drag's first write.
        host.beginDockDrag(currentRef, sessionFor(currentRef).name, move);
        shield.style.cursor = "grabbing";
        shield.hidden = false;
        panel.dataset.dragging = "";
      }
      rect = moveRect(from, dx, dy, b, l);
      // Only a transform moves the card: no layout, no repaint of its content.
      panel.style.transform = `translate3d(${Math.round(rect.x)}px, ${Math.round(rect.y)}px, 0)`;
    };
    const onEnd = (): void => {
      head.removeEventListener("pointermove", onMove);
      head.removeEventListener("pointerup", onEnd);
      head.removeEventListener("pointercancel", onEnd);
      shield.hidden = true;
      delete panel.dataset.dragging;
      if (!moved) return;
      // At rest the card is a whole-pixel 2D translate, so its text is sharp (a 3D layer rasterises it soft).
      panel.style.transform = `translate(${Math.round(rect.x)}px, ${Math.round(rect.y)}px)`;
      remember();
    };
    head.addEventListener("pointermove", onMove);
    head.addEventListener("pointerup", onEnd);
    head.addEventListener("pointercancel", onEnd);
  });

  // ---- Resizing from the eight edges and corners ---------------------------------------------------------------------
  for (const handle of handles) {
    const edge = handle.dataset.edge as Edge8;
    handle.addEventListener("pointerdown", (event) => {
      if (isSheet() || event.button !== 0 || !isOpen) return;
      event.preventDefault();
      event.stopPropagation();
      handle.setPointerCapture(event.pointerId);
      shield.style.cursor = getComputedStyle(handle).cursor;
      shield.hidden = false;
      const startX = event.clientX, startY = event.clientY, from = { ...rect }, b = bounds(), l = limits();
      // One size per animation frame, whatever the pointer's rate: each size lays the terminal out once (#691, D427).
      let frame = 0, last: PointerEvent | undefined;
      const apply = (): void => {
        cancelAnimationFrame(frame);
        frame = 0;
        if (!last) return;
        rect = resizeRect(edge, from, last.clientX - startX, last.clientY - startY, b, l);
        last = undefined;
        panel.style.width = `${Math.round(rect.w)}px`;
        panel.style.height = `${Math.round(rect.h)}px`;
        panel.style.transform = `translate(${Math.round(rect.x)}px, ${Math.round(rect.y)}px)`;
      };
      const onMove = (move: PointerEvent): void => {
        last = move;
        frame ||= requestAnimationFrame(apply);
      };
      const onEnd = (): void => {
        handle.removeEventListener("pointermove", onMove);
        handle.removeEventListener("pointerup", onEnd);
        handle.removeEventListener("pointercancel", onEnd);
        apply();
        shield.hidden = true;
        remember();
        emit();
      };
      handle.addEventListener("pointermove", onMove);
      handle.addEventListener("pointerup", onEnd);
      handle.addEventListener("pointercancel", onEnd);
    });
  }

  // ---- Docking: the card flies into the tile it becomes ---------------------------------------------------------------
  const dock = (landing?: object, source: "pointer" | "keyboard" = "pointer"): void => {
    if (!isOpen) return;
    const ref = currentRef;
    isOpen = false;
    const id = host.onDock(ref, landing);
    previousFocus = null;
    const finish = (): void => { spring.configure({ visualDuration: reducedMotion() ? 0.12 : 0.24 }); spring.set(0, source === "keyboard"); emit(); };
    if (source === "keyboard" || isSheet() || !id) { finish(); return; }
    // The tile exists once the host has laid it out; the card shrinks into its box (frame, radius and place), and the
    // terminal inside fades out as the real window's own content takes over.
    requestAnimationFrame(() => {
      const tile = host.tileBox(id);
      if (tile && !reducedMotion()) {
        const o = root.getBoundingClientRect();
        clearAnchor();
        anchor = { box: { x: tile.left - o.left, y: tile.top - o.top, w: Math.max(1, tile.width), h: Math.max(1, tile.height) }, radius: tile.radius };
      }
      finish();
    });
  };

  // ---- A phone's sheet follows the finger ---------------------------------------------------------------------------
  const peek = (progress: number): void => {
    if (!isSheet()) return;
    const next = choose();
    if (next === undefined) return;
    if (!fingerDown) {
      fingerDown = true;
      if (!isOpen) {
        clearTimeout(sleepTimer);
        stream = "live";
        mountSession(next);
        root.hidden = false;
        root.inert = false;
        root.dataset.sheet = "true";
        panel.style.willChange = "transform, opacity";
        applySize();
      }
    }
    spring.value = unit(progress);
    draw(spring.value);
  };
  const settle = (shouldOpen: boolean, velocity = 0): void => {
    if (!fingerDown) return;
    fingerDown = false;
    const wasOpen = isOpen;
    isOpen = shouldOpen;
    sheetOffset = 0;
    spring.configure({ visualDuration: reducedMotion() ? 0.12 : 0.2 });
    // A fling carries the finger's speed (Spring.fling is critically damped: it never passes its end).
    if (reducedMotion() || !velocity) spring.set(shouldOpen ? 1 : 0, false);
    else spring.fling(shouldOpen ? 1 : 0, velocity / Math.max(1, panel.offsetWidth) * 1000);
    if (shouldOpen && !wasOpen) body?.focus();
    emit();
  };
  // Dragging the open sheet to the right takes it away; it follows the finger 1:1 and leaves from there.
  let touchDrag: { x: number; y: number; t: number; active: boolean } | undefined;
  panel.addEventListener("touchstart", (event) => {
    if (!isSheet() || !isOpen || event.touches.length !== 1) return;
    const t = event.touches[0]!;
    touchDrag = { x: t.clientX, y: t.clientY, t: performance.now(), active: false };
  }, { passive: true });
  panel.addEventListener("touchmove", (event) => {
    if (!touchDrag || event.touches.length !== 1) return;
    const t = event.touches[0]!, dx = t.clientX - touchDrag.x, dy = t.clientY - touchDrag.y;
    if (!touchDrag.active) {
      if (dx > 14 && dx > Math.abs(dy) * 1.4) touchDrag.active = true; else return;
    }
    fingerDown = true;
    sheetOffset = Math.max(0, dx);
    draw(1);
  }, { passive: true });
  panel.addEventListener("touchend", () => {
    if (!touchDrag) return;
    const was = touchDrag;
    touchDrag = undefined;
    if (!was.active) return;
    const dist = sheetOffset, size = Math.max(1, panel.offsetWidth), elapsed = Math.max(16, performance.now() - was.t);
    const away = dist / size > 0.28 || dist / elapsed > 0.9;
    // The offset becomes progress so the spring carries on from where the finger let go.
    spring.value = 1 - dist / size;
    sheetOffset = 0;
    settle(!away, away ? -(dist / elapsed) : 0);
  }, { passive: true });

  const onResize = (): void => {
    if (!isOpen || isSheet()) return;
    rect = clampRect(rect, bounds(), limits());
    applySize();
    draw(spring.value);
  };
  window.addEventListener("resize", onResize);

  return {
    root,
    panel,
    open,
    close,
    toggle,
    dock,
    peek,
    settle,
    state,
    dispose() {
      clearTimeout(sleepTimer);
      window.removeEventListener("resize", onResize);
      body?.dispose();
      root.remove();
    },
  };
}
