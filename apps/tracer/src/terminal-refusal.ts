/**
 * Public terminal-open reasons become plain guidance; server text is never interpolated into product copy.
 *
 * Every refusal names what happened and the one action that helps, so a window that could not open a shell never
 * waits silently: the window's strip shows `message` with that action (canvas/windows/session-ui.on-demand.ts).
 */
import { ActionRefused } from "./connection";

/**
 * The server's own device refused a shell as another account: the server runs without root, and so does the infraternal
 * agent it starts. That is by design (D436, #892), so the help is the device's own infraternal agent, not root.
 */
const ROOTLESS = "This server runs without root, so it can't open shells as other accounts. Install the infraternal agent on this device, or add another device.";

/**
 * The one action that helps after a refusal: ask again, add another host, open the host's sessions (to close one), add a
 * host again whose identity no longer matches (D449, #580 JPIN B), or none (only closing the window is left).
 */
export type RefusalAction = "retry" | "add-host" | "sessions" | "add-again" | "none";

/** What a refusal says (`message`), whether the sessions list helps (`sessionList`), and its one helpful `action`, and `calm` when the state clears by itself and so is not an error (it gets the info icon, never the red cross; D393). */
export interface TerminalRefusal { message: string; sessionList: boolean; action: RefusalAction; calm?: true }

/** Turns a refused `ssh.session.open` into the words and the action its window shows. */
export function terminalRefusal(error: unknown, hostName?: string, remote = false): TerminalRefusal {
  // User copy says "device" (D469 as amended, 2026-12-11); the code keeps its `host` names.
  const host = hostName?.trim() || "This device";
  if (error instanceof ActionRefused) {
    switch (error.reason) {
      case "host_memory_low": {
        const memory = error.memory;
        const details = memory ? ` (${memory.availableMiB} MiB free, ${memory.sessionCount} ${memory.sessionCount === 1 ? "session" : "sessions"} running)` : "";
        return { message: `${host} is low on memory${details}. Close sessions you no longer need.`, sessionList: true, action: "sessions" };
      }
      case "invalid": return { message: "This terminal request is not valid. Try opening a new window.", sessionList: false, action: "none" };
      case "permission": return remote
        ? { message: `${host} can't open a shell as the requested account. Check which account runs infraternal on ${host}.`, sessionList: false, action: "retry" }
        : { message: ROOTLESS, sessionList: false, action: "add-host" };
      case "no_login": {
        if (!remote) return { message: ROOTLESS, sessionList: false, action: "add-host" };
        const account = error.executionUid === undefined ? "its own account" : `the account with user ID ${error.executionUid}`;
        return { message: `${host} couldn't open a shell as ${account}. Check the account on ${host}.`, sessionList: false, action: "retry" };
      }
      // The host has systemd but was too busy to answer when the login started: asking again usually works.
      case "probe_timeout": return { message: `${host} is too busy to start a shell right now.`, sessionList: false, action: "retry" };
      // A root host without systemd cannot prove a revoked login is gone, so it opens none (D354). Name the two ways
      // that work; the action is a host that can.
      case "no_systemd": return {
        message: `${host} has no systemd, so infraternal can't open logins there as root. Reinstall infraternal there without root, or add a device with systemd.`,
        sessionList: false, action: "add-host",
      };
      // The account may not use this host: only its owner can change that, so there is nothing to retry.
      case "forbidden":
      case "denied": return { message: `You do not have access to ${hostName?.trim() || "this device"}. Ask an admin for access.`, sessionList: false, action: "none" };
      case "host_memory_unavailable": return { message: `${host} couldn't check its available memory.`, sessionList: false, action: "retry" };
      case "resource_unavailable": return { message: `${host} couldn't start a shell.`, sessionList: false, action: "retry" };
      // A root upgrade (D376) holds the host's shells for a short while; it ends by itself, so name that and the way back (D393).
      case "host_upgrading": return { message: `${host} is being upgraded and will be back shortly.`, sessionList: false, action: "retry", calm: true };
      // The device could not open a shell just now, for a reason that passes. The sentence names no server: every
      // terminal runs privately on the device (#893, D422), so the server is never the thing to check.
      case "unavailable": return { message: `${host} can't open a shell right now.`, sessionList: false, action: "retry" };
    }
  }
  return { message: "Couldn't open this terminal. Check your connection.", sessionList: false, action: "retry" };
}

/**
 * The stop for a host whose identity does not match the one your devices approved (owner, 2026-12-09, #580 JPIN B, D449).
 *
 * A legitimate key change never needs approval here: a reinstall joins again with a join key and an admin device signs it
 * into the approved machine list, so the tab learns the new key before it connects. This stop therefore shows only for a
 * bug or an attack. The window stays closed, with no quiet fallback through the server, no approval and no override
 * (owner: "agreed", 2026-12-09). The one way forward is adding the host again. The copy says what happened, never how
 * the check works (COPY.md §2a).
 *
 * Mockup only for now (D452, D481): preview builds show it with `?identity=changed`; the real stop is wired after the
 * owner approves the mockup.
 */
export function identityChangedRefusal(hostName?: string): TerminalRefusal {
  const host = hostName?.trim() || "this device";
  return { message: `Connection stopped: ${host}'s identity doesn't match. Reinstalled it?`, sessionList: false, action: "add-again" };
}

/**
 * The stop for a host this browser could not confirm before opening the terminal (D491, #580 review P1.4).
 *
 * Shown when this browser checks host identities and the check fails, the host is missing from the list it checks
 * against, or the machine answering cannot prove the identity it should hold. The window stays in its usual refusal
 * state and never falls back to a path the check does not cover, so there is nothing to retry from here (action
 * `none`). The copy names the outcome, never how the check works.
 */
export function identityUnconfirmedRefusal(hostName?: string): TerminalRefusal {
  const host = hostName?.trim() || "device";
  return { message: `Connection stopped: couldn't confirm this is the real ${host}.`, sessionList: false, action: "none" };
}

/** `{device}` in terminal copy: the device's name, or "this device" (plan r2 §4). */
function deviceName(hostName: string | undefined, start = false): string {
  const name = hostName?.trim();
  if (name) return name;
  return start ? "This device" : "this device";
}

/**
 * The refusal for a device this browser cannot open terminals on yet, because the browser holds no trusted copy of
 * the device's key (`unverified`, plan r5 §4 and the S7 build rows; #893). The web app never takes a key the server
 * names, so until this browser is set up the window says so plainly. The copy names the outcome only (no "check" or
 * "confirm" line: owner, 2026-12-11).
 *
 * `action` is `none` for now: there is no button, and the window asks again by itself when this browser gains an
 * anchor. #897 is where the "set up this browser" action plugs in; it replaces `none` here.
 */
export function unverifiedRefusal(hostName?: string): TerminalRefusal {
  return { message: `${deviceName(hostName, true)} can't open terminals in this browser yet.`, sessionList: false, action: "none", calm: true };
}

/**
 * The refusal for re-attaching a session whose account was never recorded (`account_unconfirmed`, plan r3): it started
 * before the update. The words are the server's existing sentence with "device"; a new terminal is the way on, and
 * nothing retries by itself.
 */
export function accountUnconfirmedRefusal(): TerminalRefusal {
  return { message: "This terminal started before the update, so its access can't be confirmed. Open a new terminal on this device.", sessionList: false, action: "none" };
}

/**
 * What a window says while it cannot reach its device privately and keeps trying (plan r2 §4). `temporary` is a
 * passing failure (backoff 2–30 s); `not-yet` is a device that cannot open private terminals yet (every 5 min). Both
 * are calm: the state clears by itself. Neither offers another path.
 */
export function privateWaitMessage(kind: "temporary" | "not-yet", hostName?: string): string {
  return kind === "temporary"
    ? `Can't reach ${deviceName(hostName)} privately. Still trying.`
    : `${deviceName(hostName, true)} can't open private terminals yet. It keeps trying.`;
}

/**
 * Whether a window's refusal still shows (#893). `refusedFor` is the session the window showed when it was refused
 * (undefined for a window that had none); `shown` is the session it shows now; `connected` is whether its terminal is
 * attached now.
 *
 * A refusal goes once the window shows another session or a new shell, and once its terminal is attached again: an
 * `unverified` window that gains an anchor reconnects to the very same session, and its strip must not stay behind.
 */
export function refusalStillShows(refusedFor: string | undefined, shown: string | undefined, connected: boolean | undefined): boolean {
  return refusedFor === shown && connected !== true;
}
