// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Own a terminal's shared mesh socket for exactly the lifetime of its extension port.
 *
 * An open that fails tells the tab why, with one word from the shared list (`refusal.ts`), so the window can show
 * the right state instead of guessing (#893). There is no other path for the tab to fall back to (D422 as amended).
 */
import { OpenRefused, type MeshRefusalReason } from "./refusal";

/** The binary WebSocket surface used by the extension, supplied by the shared mesh engine. */
export interface PeerSocket {
  readonly readyState: number;
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null;
  onclose: ((event: CloseEvent) => void) | null;
  onerror: ((event: Event) => void) | null;
  send(bytes: ArrayBuffer): void;
  close(): void;
}

/**
 * Events sent back to a terminal's tab. A `closed` event carries a `reason` only when the open failed before the
 * tunnel was ready; a close after that (a drop, a pause, the tab leaving) carries none.
 */
export type PeerEvent =
  | { type: "ready" }
  | { type: "closed"; reason?: MeshRefusalReason }
  | { type: "bytes"; bytes: ArrayBuffer };

/** A one-use, abortable terminal connection. A stopped peer never forwards another frame. */
export class ExtensionPeer {
  private readonly abort = new AbortController();
  private socket?: PeerSocket;
  private started = false;

  /** Let the owner provide a lease-scoped opener and the port that receives events. */
  constructor(
    private readonly connect: (signal: AbortSignal) => Promise<PeerSocket>,
    private readonly emit: (event: PeerEvent) => void,
  ) {}

  /** Open on the first terminal request and discard a socket that arrives after teardown. */
  async open(): Promise<void> {
    if (this.started || this.abort.signal.aborted) return;
    this.started = true;
    try {
      const socket = await this.connect(this.abort.signal);
      if (this.abort.signal.aborted) {
        socket.close();
        return;
      }
      this.socket = socket;
      if (socket.readyState !== WebSocket.OPEN) {
        this.stop("unavailable");
        return;
      }
      socket.onmessage = ({ data }) => {
        if (!this.abort.signal.aborted) this.emit({ type: "bytes", bytes: data });
      };
      socket.onclose = () => this.stop();
      socket.onerror = () => this.stop();
      this.emit({ type: "ready" });
    } catch (error) {
      // A refusal with a known reason keeps it; anything else is a temporary failure.
      this.stop(error instanceof OpenRefused ? error.reason : "unavailable");
    }
  }

  /** Pass one bounded application frame without a text conversion or protocol fork. */
  send(bytes: ArrayBuffer): void {
    try {
      this.socket?.send(bytes);
    } catch {
      this.stop();
    }
  }

  /**
   * Cancel admission and detach handlers before closing so teardown cannot reenter this port. `reason` is given only
   * by a failed open; the owner's own stop (pause, the tab leaving) passes none.
   */
  stop(reason?: MeshRefusalReason): void {
    if (this.abort.signal.aborted) return;
    this.abort.abort();
    const socket = this.socket;
    this.socket = undefined;
    if (socket) {
      socket.onmessage = null;
      socket.onclose = null;
      socket.onerror = null;
      socket.close();
    }
    this.emit(reason ? { type: "closed", reason } : { type: "closed" });
  }
}
