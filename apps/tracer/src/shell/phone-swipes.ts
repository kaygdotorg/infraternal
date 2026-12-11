/**
 * Classifies the phone's edge gestures and two-finger terminal swipes without running at rest: a swipe from the left edge goes back when
 * there is a page to go back to, a swipe from the right edge pulls the Quick Terminal, and two fingers on a terminal step between windows.
 * The sidebar's own swipes (open from anywhere, close on the strip) belong to the slide-over (`phone-slide-over.ts`, D487).
 */

/** The navigation commands that a gesture can commit. */
interface SwipeHost {
  readonly root: HTMLElement;
  readonly isTerminal: (target: Element) => boolean;
  readonly shown: () => HTMLElement | undefined;
  readonly step: (forward: boolean) => boolean;
  readonly sidebarOpen: () => boolean;
  readonly back?: () => boolean;
  readonly canGoBack?: () => boolean;
  readonly quickTerminal?: (() => void) | undefined;
  /** The Quick Terminal's sheet follows the finger, from 0 to 1, and is let go with the finger's speed. */
  readonly quickPeek?: ((progress: number) => void) | undefined;
  readonly quickSettle?: ((open: boolean, velocity: number) => void) | undefined;
}

/** Swift movement can complete a shorter edge drag. */
const EDGE_FLICK = 0.5;
/** Reserve the same narrow edge on both sides of the compact view. */
const EDGE_WIDTH = 24;
/** Travel required to step between windows. */
const SWIPE_DISTANCE = 48;
/** The Quick Terminal's sheet is the screen's width less these gaps, so it moves as far as the finger does. */
const SHEET_GAPS = 16;

/** A finger remains identified even as another finger leaves the surface. */
interface Finger { readonly id: number; readonly x: number; readonly y: number }

/** The gesture that owns the initial region, decided at the start of the touch. */
type Gesture = "back" | "quick" | "step";

/** State exists only during a relevant touch. */
interface Swipe {
  readonly kind: Gesture;
  readonly start: readonly Finger[];
  readonly time: number;
  readonly width: number;
  readonly page: HTMLElement | undefined;
  dx: number;
  /** Pixels for each millisecond at the last move, for the sheet that carries it on. */
  speed: number;
  at: number;
  claimed: boolean;
}

/** Copy a touch position without retaining the event or its DOM path. */
function finger(touch: Touch): Finger {
  return { id: touch.identifier, x: touch.clientX, y: touch.clientY };
}

/** Find the tracked finger even when TouchList indices change. */
function follow(touches: TouchList, first: Finger): Finger | undefined {
  for (const touch of Array.from(touches)) if (touch.identifier === first.id) return finger(touch);
  return undefined;
}

/** Find the start zone and avoid stealing row actions or text selection from the middle. */
function gesture(host: SwipeHost, event: TouchEvent, bounds: DOMRect): Gesture | undefined {
  const first = event.touches[0];
  if (!first) return undefined;
  if (event.touches.length === 2 && !host.sidebarOpen()) {
    const last = event.touches[1]!;
    return first.target instanceof Element && host.isTerminal(first.target)
      && last.target instanceof Element && host.isTerminal(last.target) ? "step" : undefined;
  }
  if (event.touches.length !== 1) return undefined;
  // An open sidebar and a left-edge swipe with no page to go back to are the slide-over's.
  if (host.sidebarOpen()) return undefined;
  if (first.clientX - bounds.left <= EDGE_WIDTH) return host.canGoBack?.() && host.back ? "back" : undefined;
  if (bounds.right - first.clientX <= EDGE_WIDTH && host.quickTerminal) return "quick";
  return undefined;
}

/** Bind touch navigation to compact mode and restore the dragged page on every cancellation path. */
export function bindPhoneSwipes(host: SwipeHost, enabled: () => boolean, reduced: MediaQueryList, interrupt: () => void): () => void {
  const events = new AbortController();
  const { signal } = events;
  let swipe: Swipe | undefined;
  let settle: Animation | undefined;

  /** Release inline styles at once so a resting terminal keeps crisp text. */
  function clear(cancelled = true): Swipe | undefined {
    const previous = swipe;
    swipe = undefined;
    if (previous?.kind === "quick" && previous.claimed && cancelled) host.quickSettle?.(false, 0);
    if (previous?.page) {
      previous.page.style.removeProperty("transform");
    }
    return previous;
  }

  /** A second finger can claim a terminal swipe before either finger moves. */
  function start(event: TouchEvent): void {
    if (!enabled()) return;
    if (swipe?.claimed) return;
    clear();
    const bounds = host.root.getBoundingClientRect();
    const kind = gesture(host, event, bounds);
    if (!kind) return;
    settle?.cancel();
    swipe = {
      kind, start: Array.from(event.touches, finger), time: event.timeStamp,
      width: bounds.width, page: kind === "back" ? host.shown() : undefined, dx: 0, speed: 0, at: event.timeStamp, claimed: false,
    };
  }

  /** Claim horizontal movement only after it wins over scroll or pinch. */
  function move(event: TouchEvent): void {
    if (!swipe) return;
    const { start: initial, kind, page, width } = swipe;
    const first = follow(event.touches, initial[0]!);
    const second = initial[1] && follow(event.touches, initial[1]);
    if (!first || event.touches.length !== initial.length || (kind === "step" && !second)) { clear(); return; }
    let dx = first.x - initial[0]!.x;
    let dy = first.y - initial[0]!.y;
    if (second) {
      const otherX = second.x - initial[1]!.x;
      const otherY = second.y - initial[1]!.y;
      // Both fingers must travel together. Pinch and rotate stay with the browser.
      if (Math.hypot(dx - otherX, dy - otherY) > 24) { clear(); return; }
      dx = (dx + otherX) / 2;
      dy = (dy + otherY) / 2;
    }
    if (!swipe.claimed) {
      if (Math.abs(dy) > 8 && Math.abs(dy) >= Math.abs(dx)) { clear(); return; }
      if (Math.abs(dx) < 8 || Math.abs(dx) < 1.5 * Math.abs(dy)) return;
      const goesRight = kind === "back";
      if (kind !== "step" && goesRight !== (dx > 0)) { clear(); return; }
      if (!event.cancelable) { clear(); return; }
      swipe.claimed = true;
      interrupt();
    }
    event.preventDefault();
    swipe.speed = (swipe.dx - dx) / Math.max(1, event.timeStamp - swipe.at);
    swipe.at = event.timeStamp;
    swipe.dx = dx;
    if (kind === "quick") host.quickPeek?.(Math.min(1, Math.max(0, -dx) / Math.max(1, width - SHEET_GAPS)));
    if (page) {
      const share = Math.min(1, Math.max(0, dx) / Math.max(1, width));
      if (!reduced.matches) page.style.transform = `translateX(${share * width}px)`;
    }
  }

  /** Commit once when a tracked finger lifts, or return the interrupted page to rest. */
  function end(event: TouchEvent): void {
    if (!swipe || swipe.start.every((item) => follow(event.touches, item))) return;
    const result = clear(false);
    if (!result?.claimed) return;
    const { kind, page, dx, width } = result;
    if (kind === "back") {
      const travel = Math.min(width, Math.max(0, dx));
      const speed = travel / Math.max(1, event.timeStamp - result.time);
      if ((travel > width / 3 || speed > EDGE_FLICK) && host.back?.()) return;
      // Never opacity on the window (J1751): a window below full opacity is a backdrop root, so the blur inside it would have nothing to blur
      // and the page behind would show sharp for as long as it lasted. With reduced motion the page simply returns.
      if (!reduced.matches) settle = page?.animate([{ transform: `translateX(${travel}px)` }, { transform: "none" }], { duration: 180, easing: "ease-out" });
    } else if (kind === "quick" && host.quickSettle) {
      // Past a third of the way, or still moving open: it opens and carries the finger's speed on.
      const progress = Math.max(0, -dx) / Math.max(1, width - SHEET_GAPS);
      host.quickSettle(progress > 0.33 || (progress > 0.1 && result.speed > 0.3), Math.max(0, result.speed));
    } else if (kind === "step" && Math.abs(dx) >= SWIPE_DISTANCE) {
      host.step(dx < 0);
    }
  }

  host.root.addEventListener("touchstart", start, { signal, passive: true });
  host.root.addEventListener("touchmove", move, { signal, passive: false });
  host.root.addEventListener("touchend", end, { signal, passive: true });
  host.root.addEventListener("touchcancel", () => { clear(); }, { signal, passive: true });
  return () => { events.abort(); clear(); settle?.cancel(); };
}
