/**
 * The seam between the canvas and the desktop streams (D207, D208): the canvas knows nothing of the wire. The product
 * supplies an adapter with a desktop-only `MuxConnection`; mockups supply none, and then the feature is simply not offered
 * (the rule of the canvas: a feature whose adapter is missing is not drawn at all).
 *
 * `available()` is the whole gate. Today it is always false (#893, D422 as amended 2026-12-11, D491): the only screen
 * stream there is runs over the server's `/v1/ws`, which ends it on the server, and screen sharing has no private path
 * yet. So the browser never opens that stream, whatever the server's Hello says and whatever this browser once chose;
 * a screen or app window says "Screen sharing is off until it can run privately." When a private screen path exists, it
 * comes back here as its own gate, not as a switch.
 */
import type { MuxConnection } from "../../connection";
import { APPWIN_EVENT, readAppWindowsPref, writeAppWindowsPref } from "./flag";

/** The part of the connection a stream uses. */
export type StreamConnection = Pick<MuxConnection, "call" | "openStream" | "closeStream" | "send" | "isWelcomed" | "onWelcome">;

/** What the canvas asks of the desktop streams. The product builds one with `createAppWindowsAdapter`; without one, app windows are not offered. */
export interface AppWindowsAdapter {
  readonly connection: StreamConnection;
  /** Whether screen sharing may run. Always false until it has a private path (#893). */
  available(): boolean;
  /** Whether to show the Settings switch for screen sharing. Always false too: a switch for something that can't run privately is a switch to nothing (#893). */
  serverCan(): boolean;
  /** The Settings switch, remembered on this browser. */
  setWanted(on: boolean): void;
  /** The Settings switch's value. */
  readonly pref: boolean;
  /** Runs when either side of `available()` may have changed; returns the remover. */
  onChange(listener: () => void): () => void;
  /** Releases the desktop transport when the signed-in canvas goes away. */
  dispose(): void;
}

/**
 * Uses the terminal connection to learn the server's capability. The desktop connection opens on first use so a queued
 * WebSocket video message or icon reply cannot hold up terminal bytes on the same TCP connection. The desktop connection
 * stays available through preference changes so closing an app window can finish its source Stop.
 * `serverCan` and `available` are false whatever the server's Hello says (#893): the desktop bit only means the server
 * would carry the screen itself, which D422 rules out. `onChange` still follows the Hello and the old Settings
 * preference so a page that is open when this changes repaints.
 */
export function createAppWindowsAdapter(primary: MuxConnection, openDesktop: () => MuxConnection): AppWindowsAdapter {
  let desktop: MuxConnection | undefined;
  const serverCan = (): boolean => false;
  return {
    get connection() { return desktop ??= openDesktop(); },
    serverCan,
    get pref() { return readAppWindowsPref(); },
    setWanted: writeAppWindowsPref,
    available: () => false,
    onChange(listener) {
      const offCaps = primary.onServerCaps(listener);
      window.addEventListener(APPWIN_EVENT, listener);
      return () => { offCaps(); window.removeEventListener(APPWIN_EVENT, listener); };
    },
    dispose() { desktop?.dispose(); },
  };
}
