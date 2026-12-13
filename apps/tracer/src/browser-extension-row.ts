// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The "Browser extension" rows (#580, J1879): in the product, Settings → You → Browser Extension; in the shell mockup and its port, Settings → This device.
 *
 * One person, one page: this module turns the state of the browser extension on THIS browser into the shared
 * key/value rows (`packages/ui` kv-list), so the mockup and the product draw exactly the same thing. It owns the words
 * and the shape of each state. It does not talk to the extension or the server: a controller (the real one in
 * `browser-extension-connect.on-demand.ts`, a double in the mockup) tells it the state and receives the two actions.
 *
 * States (D191: a plain name, the detail in the subtitle):
 * - `missing`: the page cannot reach the extension. Either it is not installed, or it was never allowed on this server.
 *   A browser cannot tell a page which extensions exist, so the two look the same here; the note names the one step
 *   that fixes the second (press the toolbar button, allow), and the row turns to Connect on its own when that happens.
 * - `ready`: the extension answers and no profile is linked. The value is the action, "Connect this browser".
 * - `connecting`: the key is being approved and saved. The value shows the quiet busy mark; nothing else moves.
 * - `connected`: the profile is linked. A row offers "Disconnect this browser"; a paused link also offers "Resume this browser".
 * - `error`: one plain sentence says what went wrong and the value is "Try again".
 *
 * Motion is the kv-list's own: a changed value fades out and back in, the busy mark turns. This file adds no animation,
 * timer or listener (battery rule): nothing here wakes up unless a controller reports a change.
 */
import { createKeyValueList, type KeyValueList, type KeyValueRow } from "../../../packages/ui/src/kv-list";

/** Why a connect or a check failed, in the few ways a person can act on. */
export type ExtensionProblem =
  /** The extension did not answer in time. */
  | "unreachable"
  /** The server said no: the session ended, or the profile was not accepted. */
  | "refused"
  /** The passkey tap that the server asked for was cancelled or did not finish; nothing was linked. */
  | "passkey"
  /** The account already has the most linked browsers the server keeps. */
  | "limit";

/** What the page knows about the extension on this browser. */
export type ExtensionState =
  | { kind: "checking" }
  | { kind: "missing" }
  | { kind: "ready" }
  | { kind: "connecting" }
  | { kind: "connected"; /** "Chrome", "Firefox": the browser this page runs in. */ browser: string; /** When it was linked, already formatted. */ since: string; paused?: boolean }
  | { kind: "error"; problem: ExtensionProblem };

/** What a person can do on the rows. Both resolve when the controller has reported the new state. */
export interface ExtensionActions {
  /** Link this browser: approve its key and redeem the ticket. */
  connect(): void;
  /** Unlink this browser: ask the server to forget it and clear the extension's key. */
  disconnect(): void;
  /** Ask the extension again (after an install, or a refused check). */
  recheck(): void;
  /** Let a paused link work again. Optional so older doubles still type-check; the row is left out without it. */
  resume?(): void;
  /**
   * Where to get the extension, opened in a new tab: the store listing for this browser or the install steps on
   * infraternal.com, never this server (#952, #931 Q10). Build it with `browser-extension-install.ts`.
   */
  readonly installUrl: string;
}

/** The title shown above the card. */
export const EXTENSION_TITLE = "Browser extension";

/** The sentence under the title for each problem, in plain words (TASTE: say what happened and what to do). */
const PROBLEM_LINE: Record<ExtensionProblem, string> = {
  unreachable: "The extension did not answer. Check that it is on and allowed on this site.",
  refused: "The server did not accept this browser. Sign in again, then try again.",
  passkey: "Passkey not confirmed. Try again.",
  limit: "This account has too many linked browsers. Disconnect one, then try again.",
};

/** The key of the status row: the heading above already says "Browser extension", so the row names what it is about. */
const ROW_KEY = "This browser";

/** A plain sentence under the status row. A wide row spans the card, so a long sentence never squeezes into the key's width. */
const note = (text: string): KeyValueRow => ({ key: "", value: text, wide: true });

/** Builds the rows for one state. Pure: the same state and actions always give the same rows. */
export function extensionRows(state: ExtensionState, actions: ExtensionActions): KeyValueRow[] {
  const key = ROW_KEY;
  switch (state.kind) {
    case "checking":
      return [{ key, value: "Checking", mark: "busy" }, note("Looking for the extension in this browser.")];
    case "missing":
      return [
        { key, value: "Not found", mark: "off", press: { run: () => actions.recheck(), tip: "Look for the extension again" } },
        note("Installed already? Press its toolbar button on this page and allow this server. This row updates by itself."),
        { key: "", value: "How to install it", wide: true,
          press: { run: () => { window.open(actions.installUrl, "_blank", "noopener"); }, tip: "Get the extension from your browser's store or infraternal.com" } },
      ];
    case "ready":
      return [
        { key, value: "Connect this browser", press: { run: () => actions.connect(), tip: "Link this browser to your account" } },
        note("The extension is installed. Connecting links this browser to your account."),
      ];
    case "connecting":
      return [{ key, value: "Connecting", mark: "busy" }, note("Approving this browser and saving its key.")];
    case "connected":
      return [
        { key, value: state.paused ? "Paused" : "Connected", mark: state.paused ? "warn" : "ok" },
        note(state.paused ? `${state.browser}, connected ${state.since}. Paused: it opens nothing until you resume it.` : `${state.browser}, connected ${state.since}.`),
        ...(state.paused && actions.resume ? [{ key: "", value: "Resume this browser", wide: true,
          press: { run: () => actions.resume!(), tip: "Let this browser use its link again" } }] : []),
        { key: "", value: "Disconnect this browser", wide: true,
          press: { run: () => actions.disconnect(), tip: "Unlink this browser. You can connect it again." } },
      ];
    case "error":
      return [
        { key, value: "Try again", mark: "warn", press: { run: () => actions.connect(), tip: "Try to connect this browser again" } },
        note(PROBLEM_LINE[state.problem]),
      ];
  }
}

/** A controller the rows listen to: the real one talks to the extension, the mockup's is a double. */
export interface ExtensionController {
  state(): ExtensionState;
  /** Calls `listener` after each change of state. Returns the remover. */
  subscribe(listener: () => void): () => void;
  readonly actions: ExtensionActions;
}

/**
 * The card for a controller: draws now, redraws on each change, lets go on `dispose`. `heading: false` leaves out the
 * title, for a window whose own pill already names the group (TASTE: never repeat the heading in the rows below it).
 */
export function createExtensionList(controller: ExtensionController, options: { heading?: boolean } = {}): KeyValueList {
  const list = createKeyValueList(EXTENSION_TITLE);
  const group = options.heading === false ? {} : { group: EXTENSION_TITLE };
  let shown: ExtensionState["kind"] | undefined;
  /**
   * A new state writes its rows at once. The list's fade suits a value that changes within one state; between states
   * the rows mean different things ("How to install it" becomes "Disconnect this browser" in the same place),
   * and a fade there showed blank status rows beside a live Disconnect action while the page was busy loading.
   */
  const draw = (): void => {
    const state = controller.state();
    const instant = state.kind !== shown;
    shown = state.kind;
    list.set(extensionRows(state, controller.actions).map((row) => ({ ...row, ...group })), instant);
  };
  draw();
  const stop = controller.subscribe(draw);
  return { root: list.root, set: list.set, dispose: () => { stop(); list.dispose(); } };
}
