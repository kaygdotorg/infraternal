// SPDX-License-Identifier: AGPL-3.0-only
/** The target-machine tunnel owns mesh admission and supplies the ordinary terminal mux socket. */
import type { PeerSocket } from "./peer";

/**
 * An opener must abort any pending fetch or relay handshake, close an in-flight
 * relay socket, and release its keys when the signal fires. It may resolve only
 * once the authenticated target machine tunnel can carry mux frames.
 */
export type OpenExtensionPeer = (
  origin: string,
  ticket: string,
  prove: (requestBody: string) => Promise<string>,
  signal: AbortSignal,
) => Promise<PeerSocket>;

/** Refuse extension admission while the independently reviewed target-machine transport is absent. */
export const openExtensionPeer: OpenExtensionPeer = async (_origin, _ticket, _prove, signal) => {
  signal.throwIfAborted();
  throw new Error("Browser extension connection unavailable");
};
