// SPDX-License-Identifier: AGPL-3.0-only
/** Own a terminal's shared mesh socket for exactly the lifetime of its extension port. */

/** The binary WebSocket surface used by the extension, supplied by the shared mesh engine. */
export interface PeerSocket {
  readonly readyState: number;
  onmessage: ((event: MessageEvent<ArrayBuffer>) => void) | null;
  onclose: ((event: CloseEvent) => void) | null;
  onerror: ((event: Event) => void) | null;
  send(bytes: ArrayBuffer): void;
  close(): void;
}

/** Events sent back to a terminal's tab. Closure lets the tab fall back to its server socket. */
export type PeerEvent = { type: "ready" | "closed" } | { type: "bytes"; bytes: ArrayBuffer };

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
        this.stop();
        return;
      }
      socket.onmessage = ({ data }) => {
        if (!this.abort.signal.aborted) this.emit({ type: "bytes", bytes: data });
      };
      socket.onclose = () => this.stop();
      socket.onerror = () => this.stop();
      this.emit({ type: "ready" });
    } catch {
      this.stop();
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

  /** Cancel admission and detach handlers before closing so teardown cannot reenter this port. */
  stop(): void {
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
    this.emit({ type: "closed" });
  }
}
