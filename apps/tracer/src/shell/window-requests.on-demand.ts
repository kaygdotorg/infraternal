/**
 * Puts sessions on this screen when `infraternal windows …` asks (D314, D493).
 *
 * The server hands each request to the person's last-used device only, so this module also says when
 * the person uses this one (`windows.active`, at most every few seconds). A request arrives on the
 * `windows.requests` topic; this device places the window in its own layout, because the layout is
 * end-to-end encrypted and only a device can change it, then answers with `windows.answer`. The
 * answer is what the command prints.
 *
 * Owner rules (D493), and how this module keeps them:
 * - "never steal focus": `open` and `close` keep the window that has the keys and never switch the
 *   place on screen. The new window gets a short highlight and the note; only `focus` moves the keys.
 * - Phone, "Next page is fine": a phone shows one window per page, so the new window is the next page and the page on
 *   screen stays.
 * - Desktop, "Don't scroll, show a nudge": when the new window lands outside the visible part of the row, the row does
 *   not move. A small badge on that edge points at it; a click brings the window into view and leaves the keys alone.
 */
import { ICONS } from "../../../../packages/ui/src/icons";
import type { MuxConnection } from "../connection";
import { arrangement, samePlace, type LayoutEdit, type ShellLayout, type ShellPlace, type ShellTarget, type ShellWindow } from "./layout";
import { terminalIdentity, terminalTarget } from "./sections/console-targets";

/** The topic the server sends requests on. */
const TOPIC = "windows.requests";
/** Shortest gap between two "this device was used" reports. */
const TOUCH_GAP_MS = 5_000;
/** How long the new window keeps its highlight before it fades. */
const HIGHLIGHT_MS = 1_600;
/** A window counts as on screen while at least this share of its width is inside the row. */
const SEEN_SHARE = 0.5;
/** Report points for the arrival observer: every tenth of the window's area. */
const THRESHOLDS = Array.from({ length: 11 }, (_, index) => index / 10);
/** How long the row takes to place a new column, at most: the product's motion budget (TASTE). */
const SETTLE_MS = 300;
/** Most windows listed in one answer; the server caps an answer at 7 KiB. */
const MAX_LISTED = 40;

/** One request from a host, as the server sends it. */
interface WindowRequest {
  readonly id: number;
  readonly verb: "list" | "open" | "focus" | "close";
  /** `embedded` for the server's own host, else the host's ID. */
  readonly host: string;
  readonly session: string;
  readonly name?: string | null;
  /** Where to put a new window: beside or below another session's window. */
  readonly place?: { readonly side?: string; readonly session?: string } | null;
  readonly note?: string | null;
  readonly workspace?: string | null;
}

/** The answer the command prints, in the shape every CLI reply has. */
interface Answer { code: number; message: string; next: string; data: Record<string, unknown> }

/** What this module needs from the shell. */
export interface WindowRequestHost {
  readonly connection: MuxConnection;
  readonly layout: ShellLayout;
  /** Gives a window the keys, as a click on it would. */
  focus(id: string): void;
  /** A window's element, for the highlight. */
  tile(id: string): HTMLElement | undefined;
  /** Scrolls the row so a window is in view, without giving it the keys. */
  reveal(id: string): void;
  /** Says something in a toast; never takes the keys. */
  say(message: string): void;
  /** A window's title as the person sees it. */
  title(target: ShellTarget): string;
  /** Where the person touches the app. */
  readonly stage: HTMLElement;
}

/** A successful answer; `queued` is false because this device acted. */
const ok = (message: string, data: Record<string, unknown> = {}): Answer => ({ code: 0, message, next: "", data: { queued: false, ...data } });
/** A refusal with its D303 code and the next step to try. */
const refuse = (code: number, message: string, next: string): Answer => ({ code, message, next, data: {} });

/** Every place in the view with its saved arrangement: sections first, then named workspaces. */
function places(layout: ShellLayout): Array<{ place: ShellPlace; label: string; windows: readonly ShellWindow[]; focus: string | null }> {
  const view = layout.current();
  const all: Array<{ place: ShellPlace; label: string }> = [
    ...Object.keys(view.sections).map((section) => ({ place: { section }, label: section })),
    ...Object.entries(view.workspaces).map(([workspace, { name }]) => ({ place: { workspace }, label: name })),
  ];
  return all.map(({ place, label }) => {
    const shown = arrangement(view, place);
    return { place, label, windows: shown.columns.flatMap((column) => column.windows), focus: shown.focus };
  });
}

/** The window that shows `target`, preferring the place on screen. */
function find(layout: ShellLayout, target: ShellTarget): { place: ShellPlace; window: ShellWindow } | undefined {
  const current = layout.current().current;
  const all = places(layout).sort((a, b) => Number(samePlace(b.place, current)) - Number(samePlace(a.place, current)));
  for (const { place, windows } of all) {
    const found = windows.find((item) => item.target.section === target.section && item.target.kind === target.kind && item.target.ref === target.ref);
    if (found) return { place, window: found };
  }
  return undefined;
}

/**
 * Which edge of the row a window is hidden behind, or nothing when enough of it shows. Both boxes are in the same
 * screen coordinates; `view` is the row's visible box. A window with no width (another page on a phone) is not
 * "off-screen" in this sense: it has no edge to point at.
 */
export function offscreenSide(tile: { left: number; width: number }, view: { left: number; width: number }): "left" | "right" | undefined {
  if (tile.width <= 0 || view.width <= 0) return undefined;
  const shown = Math.min(tile.left + tile.width, view.left + view.width) - Math.max(tile.left, view.left);
  if (shown >= tile.width * SEEN_SHARE) return undefined;
  return tile.left + tile.width / 2 >= view.left + view.width / 2 ? "right" : "left";
}

/** Read one event into a request, or nothing for anything else. */
function parse(event: Record<string, unknown>): WindowRequest | undefined {
  if (event.type !== "windows.request" || typeof event.id !== "number" || typeof event.host !== "string") return undefined;
  if (!["list", "open", "focus", "close"].includes(String(event.verb))) return undefined;
  return event as unknown as WindowRequest;
}

/** Start answering window requests on this device. Returns the function that stops it. */
export function startWindowRequests(host: WindowRequestHost): () => void {
  const { connection, layout } = host;
  let stopped = false;
  let lastTouch = 0;
  const timers = new Set<number>();
  /** One arrival being watched: the window it is for, and how to end the watch and take down its badge. */
  interface Watch { readonly id: string; end(now?: boolean): void }
  /** Every arrival still being watched, with a badge or not yet decided, so stopping the module ends them all. */
  const watches = new Set<Watch>();
  /** The watch whose badge is on screen. There is at most one badge at a time. */
  let shown: Watch | undefined;

  /**
   * Points at a window that arrived outside the visible part of the row (D493, desktop). The row stays where it is;
   * the badge sits on the edge the window is behind and goes when the window is seen, closed, or replaced by a newer
   * badge. Pressing it scrolls the window into view; it never takes the keys, so the press does not focus it.
   *
   * Whether the window shows is read by an observer on the row, not measured once: the row resizes its columns after
   * the insert, so a window can look out of sight in the first frame and fit a moment later. Only the horizontal place
   * counts (offscreenSide); thresholds every tenth of the area make a stacked window that is cut off at the bottom
   * still report while it moves sideways.
   *
   * A new arrival takes over the badge only once its own window turns out to be out of sight, and then at once, so two
   * badges never overlap; an arrival that lands in sight leaves an earlier, still unseen badge where it is.
   */
  const point = (id: string, label: string): void => {
    for (const watch of watches) if (watch.id === id) watch.end(true);
    const tile = host.tile(id);
    const strip = tile?.closest<HTMLElement>(".sh-window-strip");
    const main = strip?.parentElement;
    if (!tile || !strip || !main || tile.closest(".sh-root[data-phone]") || typeof IntersectionObserver !== "function") return;
    let badge: HTMLButtonElement | undefined;
    /** What had the keyboard before the badge was reached by Tab; it gets the keys back when the badge goes. */
    let before: HTMLElement | null = null;
    const name = document.createElement("span");
    name.textContent = label;
    const watching = new AbortController();
    const watch: Watch = {
      id,
      /** Ends the watch: the badge fades out, or goes at once when it is replaced or the module stops. */
      end(now = false) {
        watching.abort();
        watches.delete(watch);
        if (shown === watch) shown = undefined;
        const leaving = badge;
        badge = undefined;
        if (!leaving) return;
        // A badge reached with the keyboard hands the keys back where they were, without moving the row.
        if (document.activeElement === leaving && before?.isConnected) before.focus({ preventScroll: true });
        leaving.tabIndex = -1;
        leaving.disabled = true;
        if (now) { leaving.remove(); return; }
        leaving.dataset.leaving = "";
        // The badge fades out on the product ease-out; it is gone well inside the motion budget.
        const timer = window.setTimeout(() => { timers.delete(timer); leaving.remove(); }, 200);
        timers.add(timer);
      },
    };
    /** Draws the badge for `side`: the chevron points out of the row and the name sits on the inner side of it. */
    const paint = (button: HTMLButtonElement, side: "left" | "right"): void => {
      button.dataset.side = side;
      button.innerHTML = `<svg viewBox="0 0 24 24" aria-hidden="true">${side === "right" ? ICONS.next : ICONS.previous}</svg>`;
      if (side === "right") button.prepend(name); else button.append(name);
    };
    /** Puts the badge on `side`, taking over from an earlier badge, or moves it if the window went behind the other edge. */
    const show = (side: "left" | "right"): void => {
      if (badge) { if (badge.dataset.side !== side) paint(badge, side); return; }
      if (shown && shown !== watch) shown.end(true);
      shown = watch;
      badge = document.createElement("button");
      badge.type = "button";
      badge.className = "ui-pill sh-arrival";
      badge.setAttribute("aria-label", `Show ${label}`);
      paint(badge, side);
      // A press would focus the badge and take the keys from the window that has them; only the click acts.
      badge.addEventListener("mousedown", (event) => { event.preventDefault(); }, { signal: watching.signal });
      badge.addEventListener("focus", (event) => { before = event.relatedTarget as HTMLElement | null; }, { signal: watching.signal });
      badge.addEventListener("click", () => { watch.end(); host.reveal(id); }, { signal: watching.signal });
      main.append(badge);
    };
    // The row places and glides the new column over a few frames after the insert, so an early "in sight" report can be
    // a box still on its way. Until the row has settled, such a report does not end the watch; a badge already up does.
    let settled = false;
    let inSight = false;
    const settle = window.setTimeout(() => {
      timers.delete(settle);
      settled = true;
      if (inSight) watch.end();
    }, SETTLE_MS);
    timers.add(settle);
    watching.signal.addEventListener("abort", () => { window.clearTimeout(settle); timers.delete(settle); });
    const seen = new IntersectionObserver((entries) => {
      const entry = entries.at(-1);
      if (!entry?.rootBounds) return;
      const side = offscreenSide(entry.boundingClientRect, entry.rootBounds);
      inSight = !side;
      // Once the window has been seen, the nudge is done; a later scroll that hides it again is the person's own.
      if (side) show(side);
      else if (badge || settled) watch.end();
    }, { root: strip, threshold: THRESHOLDS });
    seen.observe(tile);
    watching.signal.addEventListener("abort", () => { seen.disconnect(); });
    // A closed window never reports again; the layout says when it went.
    const unsubscribe = layout.subscribe(() => { requestAnimationFrame(() => { if (!tile.isConnected) watch.end(); }); });
    watching.signal.addEventListener("abort", unsubscribe);
    watches.add(watch);
  };

  /** Tell the server this device is the one the person uses now. */
  const touch = (): void => {
    const now = performance.now();
    if (stopped || now - lastTouch < TOUCH_GAP_MS) return;
    lastTouch = now;
    connection.call("windows.active", {}).catch(() => undefined);
  };

  /** A short highlight on a window that arrived, its note, and a badge if it landed out of sight. Never moves the keys. */
  const arrived = (id: string, label: string, note: string | null | undefined): void => {
    requestAnimationFrame(() => {
      if (stopped) return;
      point(id, label);
      const tile = host.tile(id);
      if (tile) {
        tile.dataset.arrived = "";
        const timer = window.setTimeout(() => { timers.delete(timer); delete tile.dataset.arrived; }, HIGHLIGHT_MS);
        timers.add(timer);
      }
    });
    host.say(note ? `${label}: ${note}` : `${label} is on your screen.`);
  };

  /** The `list` answer: every window on this device, in the order the person sees them. */
  const list = (): Answer => {
    const focused = layout.active().focus;
    const windows = places(layout).flatMap(({ label, windows }) => windows.map((item) => {
      const terminal = item.target.kind === "terminal" ? terminalIdentity(item.target.ref) : undefined;
      return {
        place: label, kind: item.target.kind, title: host.title(item.target), focused: item.id === focused,
        ...(terminal ? { session: terminal.sessionId, host: terminal.hostId } : {}),
      };
    }));
    return ok(windows.length ? `${windows.length} windows on your screen.` : "No windows on your screen.", { windows: windows.slice(0, MAX_LISTED) });
  };

  /** Where a new window goes: the named workspace, or the place of the window it goes beside or below. */
  const destination = (request: WindowRequest): { place: ShellPlace; edit: (id: string, column: string, target: ShellTarget) => LayoutEdit } | Answer => {
    const view = layout.current();
    let place: ShellPlace = "section" in view.current && view.current.section !== "console" ? { section: "console" } : view.current;
    if (request.workspace) {
      const named = Object.entries(view.workspaces).find(([, { name }]) => name === request.workspace);
      if (!named) return refuse(4, `There is no workspace named ${request.workspace} on your screen.`, "Create it in the app first, or leave out --workspace.");
      place = { workspace: named[0] };
    }
    const anchor = request.place?.session ? find(layout, terminalTarget(request.host, request.place.session)) : undefined;
    const usable = anchor && (!request.workspace || samePlace(anchor.place, place)) ? anchor : undefined;
    if (usable) place = usable.place;
    const shown = arrangement(view, place);
    const column = usable && shown.columns.find((item) => item.windows.some((slot) => slot.id === usable.window.id));
    return {
      place,
      edit: (id, newColumn, target) => ({
        type: "arrange", place,
        operation: {
          type: "insert", id, column: newColumn, target,
          to: usable && request.place?.side === "below" ? { type: "below", anchor: usable.window.id }
            : column ? { type: "after", anchor: column.id } : { type: "end" },
        },
      }),
    };
  };

  /** Act on one request and say what happened. */
  const act = (request: WindowRequest): Answer => {
    if (request.verb === "list") return list();
    const target = terminalTarget(request.host, request.session);
    if (!terminalIdentity(target.ref)) return refuse(2, "That window request names no session.", "Update infraternal on the device that asked.");
    const label = request.name || host.title(target);
    const shown = find(layout, target);
    if (request.verb === "close") {
      if (!shown) return refuse(4, `${label} is not on your screen.`, "List what is with infraternal windows.");
      layout.commit({ type: "arrange", place: shown.place, operation: { type: "close", id: shown.window.id } });
      return ok(`Closed ${label}.`);
    }
    if (request.verb === "focus") {
      if (!shown) return refuse(4, `${label} is not on your screen.`, `Put it there first with infraternal windows open ${request.session}.`);
      if (!samePlace(shown.place, layout.current().current)) layout.commit({ type: "open", place: shown.place });
      host.focus(shown.window.id);
      return ok(`${label} has the keys.`);
    }
    if (shown) { arrived(shown.window.id, label, request.note); return ok(`${label} is already on your screen.`); }
    const where = destination(request);
    if ("code" in where) return where;
    // The insert gives the new window the place's focus; the same commit hands it straight back (D493).
    const before = arrangement(layout.current(), where.place).focus;
    const id = crypto.randomUUID();
    const edits: LayoutEdit[] = [where.edit(id, crypto.randomUUID(), target)];
    if (before) edits.push({ type: "arrange", place: where.place, operation: { type: "focus", id: before } });
    if (!layout.commitAll(edits).changed) return refuse(1, `${label} could not be placed.`, "Try again, or open it from the session list.");
    arrived(id, label, request.note);
    return ok(`Opened ${label}${request.place?.side ? ` ${request.place.side} your window` : ""}.`);
  };

  const subscription = connection.subscribe({ topic: TOPIC }, (event) => {
    const request = parse(event);
    if (!request || stopped) return;
    let reply: Answer;
    try { reply = act(request); } catch { reply = refuse(1, "This device could not place the window.", "Try again in a moment."); }
    connection.call("windows.answer", { id: request.id, reply }).catch(() => undefined);
  }, () => { lastTouch = 0; });

  const options = { capture: true, passive: true } as const;
  host.stage.addEventListener("pointerdown", touch, options);
  host.stage.addEventListener("keydown", touch, options);
  const visible = (): void => { if (document.visibilityState === "visible") { lastTouch = 0; touch(); } };
  document.addEventListener("visibilitychange", visible);

  return () => {
    stopped = true;
    subscription();
    host.stage.removeEventListener("pointerdown", touch, options);
    host.stage.removeEventListener("keydown", touch, options);
    document.removeEventListener("visibilitychange", visible);
    for (const watch of [...watches]) watch.end(true);
    for (const timer of timers) window.clearTimeout(timer);
  };
}
