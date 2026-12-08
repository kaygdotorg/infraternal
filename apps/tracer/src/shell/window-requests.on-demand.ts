/**
 * Puts sessions on this screen when `infraternal windows …` asks (D314, D491).
 *
 * The server hands each request to the person's last-used device only, so this module also says when
 * the person uses this one (`windows.active`, at most every few seconds). A request arrives on the
 * `windows.requests` topic; this device places the window in its own layout, because the layout is
 * end-to-end encrypted and only a device can change it, then answers with `windows.answer`. The
 * answer is what the command prints.
 *
 * Owner rules (D491), and how this module keeps them:
 * - "never steal focus": `open` and `close` keep the window that has the keys and never switch the
 *   place on screen. The new window gets a short highlight and the note; only `focus` moves the keys.
 * - "the iPhone shows splits": a phone places windows the same way; there is no special case.
 */
import type { MuxConnection } from "../connection";
import { arrangement, samePlace, type LayoutEdit, type ShellLayout, type ShellPlace, type ShellTarget, type ShellWindow } from "./layout";
import { terminalIdentity, terminalTarget } from "./sections/console-targets";

/** The topic the server sends requests on. */
const TOPIC = "windows.requests";
/** Shortest gap between two "this device was used" reports. */
const TOUCH_GAP_MS = 5_000;
/** How long the new window keeps its highlight before it fades. */
const HIGHLIGHT_MS = 1_600;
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

  /** Tell the server this device is the one the person uses now. */
  const touch = (): void => {
    const now = performance.now();
    if (stopped || now - lastTouch < TOUCH_GAP_MS) return;
    lastTouch = now;
    connection.call("windows.active", {}).catch(() => undefined);
  };

  /** A short highlight on a window that arrived, and its note. Never moves the keys. */
  const arrived = (id: string, label: string, note: string | null | undefined): void => {
    requestAnimationFrame(() => {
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
    if (!terminalIdentity(target.ref)) return refuse(2, "That window request names no session.", "Update infraternal on the host that asked.");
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
    // The insert gives the new window the place's focus; the same commit hands it straight back (D491).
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
    for (const timer of timers) window.clearTimeout(timer);
  };
}
