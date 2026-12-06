/** The product's `MeshTransport`: the one multiplexed connection (`src/connection.ts`, D183). */
import type { MuxConnection } from "../../connection";
import type { MeshTransport } from "./protocol";

/** Adapts the page's existing connection. The shell can open Mesh before it opens a terminal. */
export function connectionTransport(connection: MuxConnection, ready: "terminal" | "welcome" = "terminal"): MeshTransport {
  return {
    // A frame sent while the socket is down is dropped and its call would wait for the next drop; failing at once
    // lets the source say "could not reach the server" and retry when the connection is back.
    call: (action, input) => (connection.isWelcomed ? connection.call(action, input) : Promise.reject(new Error("not connected"))),
    // The canvas keeps its terminal-first startup. The shell's direct Mesh and Access links use the coordinator welcome.
    onReady: (listener) => ready === "welcome" ? connection.onWelcome(listener) : connection.onTerminalAttached(listener),
    subscribe: (topic, onEvent, onOpen) => connection.subscribe({ topic }, onEvent, onOpen),
  };
}
