/**
 * The sharing adapter (D182): how layouts reach other people. Product: the instance's own sharing API (#93).
 * Mockups: a test-double transport. Without an adapter the canvas offers no sharing at all.
 */
import type { ViewModel } from "../model/types";

/** A layout sent to this person. */
export interface IncomingShare {
  id: string;
  from: string;
  to: string[];
  views: Array<{ key: string; name: string; snapshot: ViewModel }>;
}

/** What sharing needs from an instance: who the person is, who they can send to, and how to send and receive layouts. */
export interface SharingAdapter {
  /** The signed-in username. */
  me(): string;
  /** Who a layout can be sent to. */
  directory(): readonly string[];
  /** Hosts the signed-in person's own grants cover (a received layout connects through these). */
  allowedHosts(): readonly string[];
  send(message: { to: string[]; views: Array<{ key: string; name: string; snapshot: ViewModel }> }): Promise<{ id: string }>;
  /** Calls the listener with everything addressed to this person, now and whenever it changes. Returns the stop function. */
  subscribe(listener: (shares: IncomingShare[]) => void): () => void;
}
