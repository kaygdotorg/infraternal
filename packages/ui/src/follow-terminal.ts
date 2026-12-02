// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Shared follow-around ("quake") terminal overlay (J1575, #691, D418, D423).
 *
 * Floats above the workspace columns (`--z-overlay`, `ui-overlay-surface`) so the same live terminal follows you
 * across sections and workspaces without moving or squeezing the columns behind it (TASTE §4).
 *
 * Supports all three grill shapes behind one shared component:
 * - `"drawer"` (recommended default, Q1 Option B): full-height right slide-over panel (42% width desktop, 90% iPhone).
 * - `"visor"` (`?follow=b`, Q1 Option A): top drop-down sheet (42% height desktop, max 1120 px centred).
 * - `"pip"` (`?follow=c`, Q1 Option C): draggable, resizable floating corner card (tucked mini-card on iPhone).
 *
 * Motion & battery rules (TASTE §3, D422, #427):
 * - Keyboard open/close is instant (0 ms).
 * - Pointer/touch open/close uses `Spring` (`visualDuration: 0.24`, ease-out, zero overshoot), animating `transform`
 *   and `opacity` only (120 fps compositor path, zero layout thrash).
 * - Swipe-to-dismiss inherits pointer velocity via `Spring.fling` (critically damped, zero bounce).
 * - `prefers-reduced-motion: reduce` falls back to a quiet opacity-only fade (120 ms, no spatial slide).
 * - Zero `requestAnimationFrame` loops or timers at rest; hidden stream sleeps after 10 s (Q5).
 */
import { ICONS } from "./icons";
import { Spring } from "./spring";
import { openWindowMenu } from "./window-menu.on-demand";

/** The three follow-around terminal shapes from `docs/design/follow-terminal-grill.md`. */
export type FollowVariant = "drawer" | "visor" | "pip";

/** One terminal session that can be shown in the follow-around overlay's title-pill switcher (Q2: no tabs). */
export interface FollowSession {
  ref: string;
  host: string;
  name: string;
  /** The machine's operating system mark (SVG markup), shown in the title instead of the generic terminal mark. */
  iconMarkup?: string;
  /** Short one-line summary shown in the iPhone tucked PiP mini-card. */
  preview?: string;
}

/** Mounted terminal body returned by the host so the overlay stays agnostic to mock vs live PTY. */
export interface FollowBodyHandle {
  readonly root: HTMLElement;
  focus(): void;
  setCapturing(capturing: boolean): void;
  dispose(): void;
}

/** Host callbacks required by {@link createFollowTerminal}. */
export interface FollowTerminalHost {
  stage: HTMLElement;
  phone(): boolean;
  sessions(): readonly FollowSession[];
  mountBody(ref: string, capturing: boolean): FollowBodyHandle;
  /** Primary Dock button (Q7 Option C): closes overlay and inserts the terminal beside the focused window. */
  onDock(ref: string): void;
  /** Overflow menu action (Q7 Option C): closes overlay and opens the terminal in Console. */
  onOpenInConsole(ref: string): void;
  onCopyLink(ref: string): void;
  onStateChange?(state: FollowTerminalState): void;
}

/** Observable state of the follow-around terminal for deep links and checks. */
export interface FollowTerminalState {
  open: boolean;
  variant: FollowVariant;
  ref: string;
  pinned: boolean;
  capturing: boolean;
  tucked: boolean;
  stream: "live" | "sleeping";
}

/** Handle returned by {@link createFollowTerminal}. */
export interface FollowTerminal {
  readonly root: HTMLElement;
  readonly panel: HTMLElement;
  open(ref?: string, source?: "pointer" | "keyboard"): void;
  close(source?: "pointer" | "keyboard"): void;
  toggle(source?: "pointer" | "keyboard"): void;
  setVariant(variant: FollowVariant): void;
  setTucked(tucked: boolean, source?: "pointer" | "keyboard"): void;
  state(): FollowTerminalState;
  dispose(): void;
}

/** SVG paths on the shared 24 px grid for follow-terminal actions. */
const FOLLOW_GLYPH = {
  terminal: '<path d="M5 8l4.5 4L5 16M12 16h7"/>',
  chevronDown: '<path d="m7 10 5 5 5-5"/>',
  keys: '<rect x="3" y="6" width="18" height="12" rx="3"/><path d="M7 10h.01M11 10h.01M15 10h.01M8 14h8"/>',
  pin: '<path d="M9 4h6l-1 5 3 3v1.5H7V12l3-3-1-5zM12 13.5V20"/>',
  dock: '<rect x="3.5" y="4.5" width="17" height="15" rx="2.5"/><path d="M13 4.5v15"/>',
  tuck: '<path d="M7 14l5 5 5-5M7 9h10"/>',
  link: '<path d="M10 14a4 4 0 0 0 5.7 0l2.8-2.8a4 4 0 0 0-5.7-5.7L11.5 6.8"/><path d="M14 10a4 4 0 0 0-5.7 0l-2.8 2.8a4 4 0 0 0 5.7 5.7l1.3-1.3"/>',
  check: '<path d="m5 12.5 4.5 4.5L19 7.5"/>',
} as const;

/** Delay in milliseconds before a hidden follow-around terminal puts its stream to sleep (Q5). */
const SLEEP_DELAY_MS = 10_000;

/** Creates an SVG icon element on the shared 24 px grid. */
function makeIcon(path: string): string {
  return `<svg viewBox="0 0 24 24" aria-hidden="true">${path}</svg>`;
}

/** Creates a compact icon button with a warm tooltip and accessible label (TASTE §2). */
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

/**
 * Builds the shared follow-around terminal overlay.
 * Append `root` inside the app shell root (sibling of `.sh-main`) so it floats in `--z-overlay` across section switches.
 */
export function createFollowTerminal(host: FollowTerminalHost, initialVariant: FollowVariant = "drawer"): FollowTerminal {
  const root = document.createElement("div");
  root.className = "ui-follow-root";
  root.dataset.variant = initialVariant;
  root.dataset.open = "false";
  root.dataset.stream = "sleeping";
  root.hidden = true;
  root.inert = true;

  // Dimmed sliver behind the overlay on iPhone (and optional outside-click catcher when unpinned).
  const scrim = document.createElement("div");
  scrim.className = "ui-follow-scrim";
  scrim.setAttribute("aria-hidden", "true");

  const panel = document.createElement("section");
  panel.className = "ui-follow-panel ui-overlay-surface";
  panel.setAttribute("role", "dialog");
  panel.setAttribute("aria-label", "Quick terminal");

  // Header bar: session switcher pill (no tabs, D418) + compact icon actions with warm tooltips.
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

  let variant: FollowVariant = initialVariant;
  let isOpen = false;
  let pinned = false;
  let capturing = false;
  let tucked = false;
  let stream: "live" | "sleeping" = "sleeping";
  let currentRef = host.sessions()[0]?.ref ?? "";
  let body: FollowBodyHandle | undefined;
  let sleepTimer = 0;
  let previousFocus: HTMLElement | null = null;
  let dragOffset = 0;

  // Desktop custom dimensions remembered across open/close.
  let drawerWidthPx = 0;
  let visorHeightPx = 0;
  let pipRect = { x: 0, y: 0, w: 560, h: 340, placed: false };

  const reducedMotion = (): boolean => matchMedia("(prefers-reduced-motion: reduce)").matches;

  const emit = (): void => {
    root.dataset.variant = variant;
    root.dataset.open = String(isOpen);
    root.dataset.pinned = String(pinned);
    root.dataset.tucked = String(tucked);
    root.dataset.stream = stream;
    host.onStateChange?.({ open: isOpen, variant, ref: currentRef, pinned, capturing, tucked, stream });
  };

  const sessionFor = (ref: string): FollowSession =>
    host.sessions().find((s) => s.ref === ref) ?? { ref, host: ref.split("/")[0] ?? "host", name: ref.split("/")[1] ?? "shell" };

  const updateTitle = (): void => {
    const s = sessionFor(currentRef);
    // D423: one title pill format (arrow, zero middle dots).
    // The machine, then the session after an arrow; a narrow phone panel shows the machine alone (the session part is a span a style can hide).
    pillLabel.replaceChildren(document.createTextNode(s.host), Object.assign(document.createElement("span"), { className: "ui-follow-session", textContent: ` → ${s.name}` }));
    pillMark.innerHTML = s.iconMarkup ?? makeIcon(FOLLOW_GLYPH.terminal);
    tuckMark.innerHTML = s.iconMarkup ?? makeIcon(FOLLOW_GLYPH.terminal);
    pill.setAttribute("aria-label", `Switch session, current ${s.host} ${s.name}`);
    tuckLabel.textContent = `${s.host} → ${s.name}`;
    tuckPreview.textContent = s.preview ?? "";
  };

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

  const pinBtn = actionButton("Keep open when clicking outside", FOLLOW_GLYPH.pin, () => {
    pinned = !pinned;
    pinBtn.setAttribute("aria-pressed", String(pinned));
    pinBtn.dataset.active = pinned ? "true" : "false";
    pinBtn.dataset.tip = pinned ? "Auto-hide when clicking outside" : "Keep open when clicking outside";
    emit();
  });
  pinBtn.setAttribute("aria-pressed", "false");

  const dockBtn = actionButton("Dock here", FOLLOW_GLYPH.dock, () => {
    const ref = currentRef;
    close("pointer");
    host.onDock(ref);
  });

  const tuckBtn = actionButton("Tuck mini-card", FOLLOW_GLYPH.tuck, () => {
    setTucked(!tucked, "pointer");
  });

  const moreBtn = actionButton("More actions", ICONS.more, (event) => {
    moreBtn.setAttribute("aria-expanded", "true");
    openWindowMenu(host.stage, moreBtn, [
      ...(host.phone() ? [{ id: "keys", label: capturing ? "Stop sending all keys" : "Send all keys", icon: FOLLOW_GLYPH.keys, run: () => keysBtn.click() }] : []),
      { id: "console", label: "Open in Console", icon: FOLLOW_GLYPH.terminal, run: () => { const ref = currentRef; close("pointer"); host.onOpenInConsole(ref); } },
      { id: "link", label: "Copy link", icon: FOLLOW_GLYPH.link, run: () => host.onCopyLink(currentRef) },
    ], event.detail ? "pointer" : "keyboard", () => moreBtn.setAttribute("aria-expanded", "false"), { label: "Quick terminal", align: "end", hug: true });
  });
  moreBtn.setAttribute("aria-haspopup", "menu");
  moreBtn.setAttribute("aria-expanded", "false");

  const closeBtn = actionButton("Close quick terminal", ICONS.close, (event) => {
    close(event.detail ? "pointer" : "keyboard");
  });

  actions.append(keysBtn, pinBtn, dockBtn, tuckBtn, moreBtn, closeBtn);
  head.append(pill, actions);

  // Session switcher menu (Q2 Option A: one follow-around terminal, title-pill switcher).
  pill.addEventListener("click", (event) => {
    pill.setAttribute("aria-expanded", "true");
    const items = host.sessions().map((s) => ({
      id: s.ref,
      label: `${s.host} → ${s.name}`,
      icon: s.ref === currentRef ? FOLLOW_GLYPH.check : FOLLOW_GLYPH.terminal,
      run: () => {
        mountSession(s.ref);
        body?.focus();
        emit();
      },
    }));
    openWindowMenu(host.stage, pill, items, event.detail ? "pointer" : "keyboard", () => pill.setAttribute("aria-expanded", "false"), { label: "Sessions", align: "start", hug: true });
  });

  const bodySlot = document.createElement("div");
  bodySlot.className = "ui-follow-body";

  // Resize handle (left edge for drawer, bottom grabber for visor, corner for PiP).
  const resizeHandle = document.createElement("div");
  resizeHandle.className = "ui-follow-resize";
  resizeHandle.setAttribute("aria-hidden", "true");

  // Compact tucked mini-card for iPhone PiP (Q1 Option C).
  const tuckBar = document.createElement("div");
  tuckBar.className = "ui-follow-tucked ui-overlay-surface";
  tuckBar.hidden = true;
  const tuckExpand = document.createElement("button");
  tuckExpand.type = "button";
  tuckExpand.className = "ui-follow-tuck-open";
  tuckExpand.setAttribute("aria-label", "Expand quick terminal");
  const tuckMark = document.createElement("span");
  tuckMark.className = "ui-follow-mark";
  tuckMark.innerHTML = makeIcon(FOLLOW_GLYPH.terminal);
  const tuckText = document.createElement("span");
  tuckText.className = "ui-follow-tuck-text";
  const tuckLabel = document.createElement("span");
  tuckLabel.className = "ui-follow-tuck-label";
  const tuckPreview = document.createElement("span");
  tuckPreview.className = "ui-follow-tuck-preview";
  tuckText.append(tuckLabel, tuckPreview);
  tuckExpand.append(tuckMark, tuckText);
  tuckExpand.addEventListener("click", () => setTucked(false, "pointer"));
  const tuckClose = actionButton("Close quick terminal", ICONS.close, () => close("pointer"));
  tuckBar.append(tuckExpand, tuckClose);

  panel.append(head, bodySlot, resizeHandle);
  root.append(scrim, panel, tuckBar);

  // ---- Geometry helpers -------------------------------------------------------------------------------------------
  const applyGeometry = (): void => {
    const stageRect = host.stage.getBoundingClientRect();
    const w = Math.max(320, stageRect.width || window.innerWidth);
    const h = Math.max(320, stageRect.height || window.innerHeight);
    const isPhone = host.phone();
    panel.style.removeProperty("width");
    panel.style.removeProperty("height");
    panel.style.removeProperty("left");
    panel.style.removeProperty("top");
    // On phone, keep the header uncluttered so the title pill ("build-01 -> build") never clips mid-character;
    // keyboard capture moves into the overflow menu and Pin is desktop-only.
    keysBtn.hidden = isPhone;
    pinBtn.hidden = isPhone;
    tuckBtn.hidden = !(variant === "pip" && isPhone);

    if (variant === "drawer" && !isPhone) {
      const targetW = drawerWidthPx || Math.round(Math.min(w * 0.75, Math.max(360, w * 0.42)));
      panel.style.width = `${Math.round(Math.min(w * 0.75, Math.max(360, targetW)))}px`;
    } else if (variant === "visor") {
      const minH = isPhone ? 200 : 180;
      const maxH = Math.round(h * (isPhone ? 0.8 : 0.82));
      const defaultH = Math.round(h * (isPhone ? 0.48 : 0.42));
      const targetH = visorHeightPx || defaultH;
      panel.style.height = `${Math.round(Math.min(maxH, Math.max(minH, targetH)))}px`;
    } else if (variant === "pip" && !isPhone) {
      const pw = Math.min(w - 32, Math.max(320, pipRect.w));
      const ph = Math.min(h - 32, Math.max(200, pipRect.h));
      if (!pipRect.placed) {
        pipRect.x = Math.max(16, w - pw - 16);
        pipRect.y = Math.max(16, h - ph - 16);
        pipRect.placed = true;
      } else {
        pipRect.x = Math.max(12, Math.min(w - pw - 12, pipRect.x));
        pipRect.y = Math.max(12, Math.min(h - ph - 12, pipRect.y));
      }
      panel.style.width = `${Math.round(pw)}px`;
      panel.style.height = `${Math.round(ph)}px`;
      panel.style.left = `${Math.round(pipRect.x)}px`;
      panel.style.top = `${Math.round(pipRect.y)}px`;
    }
  };

  // ---- Compositor-only Spring motion (0 = hidden, 1 = open, 120 fps, zero overshoot) ------------------------------
  const applyProgress = (p: number): void => {
    const clamped = Math.max(0, Math.min(1, p));
    const reduce = reducedMotion();
    if (reduce) {
      panel.style.transform = "none";
      panel.style.opacity = String(clamped);
    } else if (variant === "drawer") {
      const tx = (1 - clamped) * 100;
      panel.style.transform = `translate3d(calc(${tx.toFixed(3)}% + ${dragOffset}px), 0, 0)`;
      panel.style.opacity = String(0.35 + 0.65 * clamped);
    } else if (variant === "visor") {
      const ty = -(1 - clamped) * 100;
      panel.style.transform = `translate3d(0, calc(${ty.toFixed(3)}% + ${dragOffset}px), 0)`;
      panel.style.opacity = String(0.35 + 0.65 * clamped);
    } else {
      // Emil Kowalski rule: subtle scale (0.95 -> 1) + translateY (12 px -> 0), never scale from 0.
      const scale = 0.95 + 0.05 * clamped;
      const ty = (1 - clamped) * 12;
      panel.style.transform = `translate3d(0, ${ty.toFixed(2)}px, 0) scale(${scale.toFixed(4)})`;
      panel.style.opacity = String(clamped);
    }
    scrim.style.opacity = String(clamped);
    if (!isOpen && clamped <= 0.001) {
      root.hidden = true;
      root.inert = true;
      panel.style.willChange = "auto";
    }
  };

  const spring = new Spring(0, applyProgress, { visualDuration: 0.24 });

  // ---- Outside click auto-hide (when unpinned) --------------------------------------------------------------------
  scrim.addEventListener("click", () => {
    if (!pinned && isOpen) close("pointer");
  });

  // ---- Resize handle (left edge for drawer, bottom for visor, corner for PiP) -------------------------------------
  resizeHandle.addEventListener("pointerdown", (event) => {
    if (event.button !== 0) return;
    event.preventDefault();
    resizeHandle.setPointerCapture(event.pointerId);
    document.documentElement.dataset.shellDragging = "resize";
    const startX = event.clientX;
    const startY = event.clientY;
    const startBox = panel.getBoundingClientRect();
    const stageRect = host.stage.getBoundingClientRect();

    const onMove = (moveEvent: PointerEvent): void => {
      if (variant === "drawer") {
        const nextW = startBox.width + (startX - moveEvent.clientX);
        drawerWidthPx = Math.round(Math.min(stageRect.width * 0.75, Math.max(360, nextW)));
        panel.style.width = `${drawerWidthPx}px`;
      } else if (variant === "visor") {
        const nextH = startBox.height + (moveEvent.clientY - startY);
        const maxH = stageRect.height * (host.phone() ? 0.8 : 0.82);
        visorHeightPx = Math.round(Math.min(maxH, Math.max(180, nextH)));
        panel.style.height = `${visorHeightPx}px`;
      } else if (variant === "pip" && !host.phone()) {
        pipRect.w = Math.round(Math.min(stageRect.width - 32, Math.max(320, startBox.width + (moveEvent.clientX - startX))));
        pipRect.h = Math.round(Math.min(stageRect.height - 32, Math.max(200, startBox.height + (moveEvent.clientY - startY))));
        panel.style.width = `${pipRect.w}px`;
        panel.style.height = `${pipRect.h}px`;
      }
    };
    const onEnd = (): void => {
      delete document.documentElement.dataset.shellDragging;
      resizeHandle.removeEventListener("pointermove", onMove);
      resizeHandle.removeEventListener("pointerup", onEnd);
      resizeHandle.removeEventListener("pointercancel", onEnd);
    };
    resizeHandle.addEventListener("pointermove", onMove);
    resizeHandle.addEventListener("pointerup", onEnd);
    resizeHandle.addEventListener("pointercancel", onEnd);
  });

  // ---- PiP drag by header (desktop) with soft edge snap on release ------------------------------------------------
  head.addEventListener("pointerdown", (event) => {
    if (variant !== "pip" || host.phone() || event.button !== 0) return;
    if ((event.target as Element).closest("button")) return;
    event.preventDefault();
    head.setPointerCapture(event.pointerId);
    document.documentElement.dataset.shellDragging = "window";
    const startX = event.clientX;
    const startY = event.clientY;
    const origX = pipRect.x;
    const origY = pipRect.y;
    const stageRect = host.stage.getBoundingClientRect();

    const onMove = (moveEvent: PointerEvent): void => {
      pipRect.x = Math.max(12, Math.min(stageRect.width - pipRect.w - 12, origX + (moveEvent.clientX - startX)));
      pipRect.y = Math.max(12, Math.min(stageRect.height - pipRect.h - 12, origY + (moveEvent.clientY - startY)));
      panel.style.left = `${Math.round(pipRect.x)}px`;
      panel.style.top = `${Math.round(pipRect.y)}px`;
    };
    const onEnd = (): void => {
      delete document.documentElement.dataset.shellDragging;
      // Soft snap to nearest corner margin if within 28 px of an edge.
      if (pipRect.x < 40) pipRect.x = 16;
      else if (stageRect.width - (pipRect.x + pipRect.w) < 40) pipRect.x = stageRect.width - pipRect.w - 16;
      if (pipRect.y < 40) pipRect.y = 16;
      else if (stageRect.height - (pipRect.y + pipRect.h) < 40) pipRect.y = stageRect.height - pipRect.h - 16;
      panel.style.left = `${Math.round(pipRect.x)}px`;
      panel.style.top = `${Math.round(pipRect.y)}px`;
      head.removeEventListener("pointermove", onMove);
      head.removeEventListener("pointerup", onEnd);
      head.removeEventListener("pointercancel", onEnd);
    };
    head.addEventListener("pointermove", onMove);
    head.addEventListener("pointerup", onEnd);
    head.addEventListener("pointercancel", onEnd);
  });

  // ---- Touch swipe-to-dismiss on iPhone (inherits finger velocity via Spring.fling) -------------------------------
  let touchDrag: { x: number; y: number; t: number; lastX: number; lastY: number; lastT: number; active: boolean } | undefined;
  panel.addEventListener("touchstart", (event) => {
    if (!host.phone() || !isOpen || event.touches.length !== 1) return;
    if (variant !== "drawer" && variant !== "visor") return;
    const t = event.touches[0]!;
    const now = performance.now();
    touchDrag = { x: t.clientX, y: t.clientY, t: now, lastX: t.clientX, lastY: t.clientY, lastT: now, active: false };
  }, { passive: true });
  panel.addEventListener("touchmove", (event) => {
    if (!touchDrag || event.touches.length !== 1) return;
    const t = event.touches[0]!;
    const dx = t.clientX - touchDrag.x;
    const dy = t.clientY - touchDrag.y;
    if (!touchDrag.active) {
      if (variant === "drawer" && dx > 14 && dx > Math.abs(dy) * 1.4) touchDrag.active = true;
      else if (variant === "visor" && dy < -14 && -dy > Math.abs(dx) * 1.4) touchDrag.active = true;
      else return;
    }
    const now = performance.now();
    touchDrag.lastX = t.clientX;
    touchDrag.lastY = t.clientY;
    touchDrag.lastT = now;
    dragOffset = variant === "drawer" ? Math.max(0, dx) : Math.min(0, dy);
    applyProgress(1);
  }, { passive: true });
  panel.addEventListener("touchend", () => {
    if (!touchDrag) return;
    const wasActive = touchDrag.active;
    const dist = Math.abs(dragOffset);
    const size = variant === "drawer" ? Math.max(1, panel.offsetWidth) : Math.max(1, panel.offsetHeight);
    const dt = Math.max(16, performance.now() - touchDrag.t) / 1000;
    const velocity = -(dist / size) / dt;
    touchDrag = undefined;
    if (!wasActive) return;
    const ratio = Math.min(1, dist / size);
    dragOffset = 0;
    if (ratio > 0.28 || Math.abs(velocity) > 1.2) {
      isOpen = false;
      spring.value = Math.max(0, 1 - ratio);
      spring.fling(0, velocity);
      scheduleSleep();
      emit();
    } else {
      spring.value = Math.max(0, 1 - ratio);
      spring.fling(1, 0);
    }
  }, { passive: true });

  // ---- Lifecycle --------------------------------------------------------------------------------------------------
  /** Drops the attachment after one grace period, or resumes it when reopened. */
  const scheduleSleep = (): void => {
    body?.setCapturing(false);
    clearTimeout(sleepTimer);
    sleepTimer = window.setTimeout(() => {
      sleepTimer = 0;
      if (!isOpen) {
        body?.dispose();
        body = undefined;
        bodySlot.replaceChildren();
        stream = "sleeping";
        emit();
      }
    }, SLEEP_DELAY_MS);
  };

  const open = (ref?: string, source: "pointer" | "keyboard" = "pointer"): void => {
    const sessions = host.sessions();
    const next = ref ?? (sessions.some((session) => session.ref === currentRef) ? currentRef : sessions[0]?.ref);
    if (!next || !sessions.some((session) => session.ref === next)) return;
    clearTimeout(sleepTimer);
    sleepTimer = 0;
    stream = "live";
    if (!isOpen && document.activeElement instanceof HTMLElement && !root.contains(document.activeElement)) {
      previousFocus = document.activeElement;
    }
    mountSession(next);
    body?.setCapturing(capturing);
    isOpen = true;
    tucked = false;
    tuckBar.hidden = true;
    panel.hidden = false;
    root.hidden = false;
    root.inert = false;
    applyGeometry();
    panel.style.willChange = "transform, opacity";
    const instant = source === "keyboard";
    spring.configure({ visualDuration: reducedMotion() ? 0.12 : 0.24 });
    spring.set(1, instant);
    emit();
    body?.focus();
  };

  const close = (source: "pointer" | "keyboard" = "pointer"): void => {
    if (!isOpen) return;
    isOpen = false;
    tucked = false;
    tuckBar.hidden = true;
    const instant = source === "keyboard";
    spring.configure({ visualDuration: reducedMotion() ? 0.12 : 0.2 });
    spring.set(0, instant);
    if (instant) {
      root.hidden = true;
      root.inert = true;
      panel.style.willChange = "auto";
    }
    scheduleSleep();
    emit();
    if (previousFocus && previousFocus.isConnected) previousFocus.focus({ preventScroll: true });
    previousFocus = null;
  };

  const toggle = (source: "pointer" | "keyboard" = "pointer"): void => {
    if (isOpen && !tucked) close(source);
    else open(undefined, source);
  };

  const setVariant = (next: FollowVariant): void => {
    variant = next;
    if (isOpen) {
      applyGeometry();
      applyProgress(spring.value);
    }
    emit();
  };

  const setTucked = (next: boolean, source: "pointer" | "keyboard" = "pointer"): void => {
    if (variant !== "pip" || !host.phone()) return;
    if (!isOpen && next) {
      open(undefined, source);
      if (!isOpen) return;
    }
    tucked = next;
    panel.hidden = tucked;
    scrim.hidden = tucked;
    tuckBar.hidden = !tucked;
    if (!tucked) body?.focus();
    emit();
  };

  const onResize = (): void => { if (isOpen) applyGeometry(); };
  window.addEventListener("resize", onResize);

  return {
    root,
    panel,
    open,
    close,
    toggle,
    setVariant,
    setTucked,
    state: () => ({ open: isOpen, variant, ref: currentRef, pinned, capturing, tucked, stream }),
    dispose() {
      clearTimeout(sleepTimer);
      window.removeEventListener("resize", onResize);
      body?.dispose();
      root.remove();
    },
  };
}
