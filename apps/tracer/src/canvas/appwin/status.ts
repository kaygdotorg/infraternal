/**
 * What an app window or a screen window honestly says about itself.
 *
 * A stream that has stopped must never look like a live picture frozen in place. Every state below therefore decides
 * three things at once: what the pill's status dot shows, whether the last picture stays (dimmed) or goes, and what
 * the window says in plain words, with the one thing the person can do about it.
 *
 * A picture that is not changing is not an error: the stream sends nothing while nothing changes (D254), so "no new
 * frame" never turns a live window into a stalled one. Only what the connection and the machine report moves a window
 * out of `live`: the socket dropping, the stream ending, a refusal, a missing permission.
 *
 * Control is a second, small axis (`ControlState`) shown quietly as an icon in the pill (D342), not a state of its own.
 *
 * Pure functions: unit-tested in `status.test.ts`.
 */
import type { WindowStatus } from "../../../../../packages/ui/src/window-card";

/** Where an app window's stream stands. Each kind is described on its own line. `permission`, `closed` and `unsupported` are final until the person acts. */
export type StreamState =
  /** Nothing asked yet (the window exists, the stream has not started). */
  | { kind: "idle" }
  /** The machine is being asked, or the stream is attaching, and no picture has arrived yet. */
  | { kind: "connecting" }
  | { kind: "live" }
  /** Not drawn on purpose (off screen, another view, the page hidden). The last picture, if any, stays dimmed. */
  | { kind: "paused" }
  /** The connection to infraternal dropped; the stream attaches again by itself. */
  | { kind: "reconnecting" }
  /**
   * The app's window is gone from the machine (the app quit or the window closed). `why` is set when the machine said
   * something more specific: `console-user-changed` means the person at the Mac's screen changed, so the machine ended
   * the stream although the app is still open.
   */
  | { kind: "closed"; why?: "console-user-changed" | "session-lost" }
  /** macOS has not allowed what streaming needs. `what` is the permission's name in System Settings. */
  | { kind: "permission"; what: "Screen Recording" | "Accessibility" }
  /** This browser cannot decode the stream. */
  | { kind: "unsupported"; reason: "decoder" | "canvas" | "codec" }
  /** Anything else that went wrong; `retry` starts it again. */
  | { kind: "failed"; reason: "unreachable" | "refused" | "decode" };

/** Who is driving the machine, as far as this window knows. */
export type ControlState =
  | { kind: "none" }
  /** Control was asked for and not yet approved. */
  | { kind: "requesting" }
  | { kind: "controlled" }
  /**
   * The person may watch but not control: no control right, another viewer holds control, or the machine has not
   * been allowed Accessibility yet (macOS lets the capture go on, so the picture stays and only input is refused).
   */
  | { kind: "view-only"; why: "rights" | "other-viewer" | "accessibility" }
  /** Someone is using the machine; remote input waits (D208 A3: local input wins for 2 s). */
  | { kind: "paused"; untilMs: number };

/** What the window draws for a stream state: the dot, whether the last picture stays, and an optional card or strip. Made by `describe`. */
export interface StateView {
  /** The pill's status dot. */
  dot: WindowStatus;
  /** The last picture stays, dimmed. False hides it (nothing true to show). */
  keepPicture: boolean;
  /** A centred card over the window, when the state needs the whole window to speak. */
  card?: { mark: "spinner" | "alert" | "lock" | "window" | "unsupported" | "offline"; title: string; hint?: string; action?: { label: string; id: "retry" | "close" } };
  /**
   * The picture is only a memory of the stream, so it is drawn dimmed. The state itself is told by the pill (the dot's
   * motion, or `mark`), never by text laid over the picture (TASTE: status is an icon with motion, not a text box).
   */
  dim?: boolean;
  /** A small icon in the pill, next to the dot, for a state the dot has no picture for. `tip` is its warm sentence. */
  mark?: { glyph: "paused"; tip: string };
}

/**
 * What the person at the Mac does to give a permission, in the words its System Settings uses. The capture app,
 * `InfraternalCaptureHelper`, holds both grants (D208). `macos` is that Mac's major version: macOS 15 renamed the
 * Screen Recording pane and macOS 27 the Accessibility pane (J1412, #580), so the Accessibility pane is named only
 * once the Mac has said its version.
 */
export function permissionSteps(what: "Screen Recording" | "Accessibility", macos?: number): string {
  const privacy = "open System Settings, Privacy & Security";
  if (what === "Screen Recording") {
    const pane = macos !== undefined && macos < 15 ? "Screen Recording" : "Screen & System Audio Recording";
    return `${privacy}, ${pane}, and turn on InfraternalCaptureHelper`;
  }
  if (macos === undefined) return `${privacy}, and let InfraternalCaptureHelper use Accessibility`;
  const pane = macos >= 27 ? "Device Control and Data Access" : "Accessibility";
  return `${privacy}, ${pane}, and turn on InfraternalCaptureHelper`;
}

/** The sentence for a missing permission, with where to go on that Mac. */
export function permissionHint(what: "Screen Recording" | "Accessibility", machine: string, macos?: number): string {
  const steps = `On ${machine}, ${permissionSteps(what, macos)}.`;
  return what === "Screen Recording"
    ? `${steps} Then try again.`
    : `Controlling ${machine} needs Accessibility. ${steps} You can still watch.`;
}

/** Turns a stream state into what the window shows, in plain words. `ctx` names the machine and app, says whether this is a whole-screen window, and gives the Mac's major version when it is known. */
export function describe(state: StreamState, ctx: { machine: string; app: string; screen: boolean; macos?: number }): StateView {
  const subject = ctx.screen ? "the screen" : ctx.app;
  switch (state.kind) {
    case "idle":
    case "connecting":
      return { dot: "connecting", keepPicture: false, card: { mark: "spinner", title: `Opening ${subject}`, hint: `Asking ${ctx.machine}` } };
    case "live":
      return { dot: "live", keepPicture: true };
    case "paused":
      return { dot: "live", keepPicture: true, dim: true, mark: { glyph: "paused", tip: `Paused. ${subject === "the screen" ? "The screen" : subject} is not drawn while this window is out of sight.` } };
    case "reconnecting":
      // The dot turns (a connecting arc) and the picture dims; the pill's own tooltip says the link is resuming.
      return { dot: "connecting", keepPicture: true, dim: true };
    case "closed":
      // One line, no blame (TASTE: messages say what happens). The app is still open there; only the stream ended.
      if (state.why === "session-lost") return { dot: "offline", keepPicture: false, card: { mark: "offline", title: "Screen sharing ended", hint: `Reconnect to start a new session on ${ctx.machine}. The infraternal agent may have restarted.`, action: { label: "Reconnect", id: "retry" } } };
      if (state.why === "console-user-changed") return { dot: "offline", keepPicture: false, card: { mark: "window", title: `The person at ${ctx.machine} changed`, hint: ctx.screen ? "Open the screen again to see it." : `${ctx.app} is still open on ${ctx.machine}. Open it again to see it.`, action: { label: "Close window", id: "close" } } };
      return { dot: "offline", keepPicture: false, card: { mark: "window", title: ctx.screen ? "The screen is not available" : `${ctx.app} was closed`, hint: ctx.screen ? `${ctx.machine} stopped sharing it.` : `The window is gone from ${ctx.machine}.`, action: { label: "Close window", id: "close" } } };
    case "permission":
      return { dot: "offline", keepPicture: false, card: { mark: "lock", title: `${ctx.machine} needs permission`, hint: permissionHint(state.what, ctx.machine, ctx.macos), action: { label: "Try again", id: "retry" } } };
    case "unsupported":
      return { dot: "offline", keepPicture: false, card: { mark: "unsupported", title: "This browser can't show app windows", hint: state.reason === "codec" ? "It cannot decode this video format. A current Chrome, Edge, Safari or Firefox can." : "It needs video decoding in the page. A current Chrome, Edge, Safari or Firefox can." } };
    case "failed":
      return { dot: "offline", keepPicture: false, card: { mark: state.reason === "unreachable" ? "offline" : "alert", title: state.reason === "unreachable" ? `${ctx.machine} can't be reached` : state.reason === "decode" ? "Couldn't decode the video stream" : `Couldn't open ${subject}`, ...(state.reason === "refused" ? { hint: `${ctx.machine} did not start the stream. It may be off or asleep.` } : {}), action: { label: "Try again", id: "retry" } } };
  }
}

/** The words about control, or nothing: the pill's icon carries `mark`, its warm tooltip carries `text`. */
export function controlLine(control: ControlState, machine: string, macos?: number): { text: string; mark: "controlled" | "view" | "paused" } | undefined {
  switch (control.kind) {
    case "none": return undefined;
    case "requesting": return { text: "Taking control", mark: "controlled" };
    case "controlled": return { text: "Controlled from infraternal", mark: "controlled" };
    case "view-only": return { text: control.why === "accessibility" ? permissionHint("Accessibility", machine, macos) : control.why === "rights" ? "View only" : "Another viewer is in control", mark: "view" };
    case "paused": return { text: `Paused while someone uses ${machine}`, mark: "paused" };
  }
}

/** Whether the stream may be asked for again after `state` (the Try again action), or is final. */
export const retryable = (state: StreamState): boolean => state.kind === "failed" || state.kind === "permission";

/**
 * The next state when the connection to the server drops or returns. A window that was never live starts over
 * (connecting); one that was live keeps its picture and says it is reconnecting. A final state stays final.
 */
export function onConnection(state: StreamState, up: boolean, hadPicture: boolean): StreamState {
  if (state.kind === "closed" || state.kind === "unsupported" || state.kind === "permission") return state;
  if (!up) return state.kind === "idle" || state.kind === "paused" ? state : hadPicture ? { kind: "reconnecting" } : { kind: "connecting" };
  return state.kind === "reconnecting" ? { kind: "connecting" } : state;
}
