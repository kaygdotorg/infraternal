/** Connects the preview's one-time layout copies to the test double's event stream. */
import { PEOPLE, usernameOf } from "./data";
import type { IncomingShare, SharingAdapter } from "../sharing/adapter";
import { allowedHosts, type MockWorld } from "./world";

/** The preview refreshes the incoming stream after it rebuilds the selected person's canvas. */
interface MockSharing extends SharingAdapter {
  refresh(): void;
}

/** Opens an incoming stream only for the preview person who can receive copies. */
export function createMockSharing(world: MockWorld): MockSharing {
  const me = (): string => usernameOf(world.role);
  let events: EventSource | undefined;
  let receive: ((shares: IncomingShare[]) => void) | undefined;

  /** Reconnect after the canvas resets its inbox, and stop when it switches to a sender. */
  const refresh = (): void => {
    events?.close();
    events = undefined;
    if (!receive || world.role !== "asha") return;
    const next = new EventSource(`/__mock/shares?for=${encodeURIComponent(me())}`);
    events = next;
    next.onmessage = (message) => {
      if (events === next) receive?.((JSON.parse(message.data) as { shares: IncomingShare[] }).shares);
    };
  };

  return {
    me,
    directory: () => PEOPLE,
    allowedHosts: () => allowedHosts(world.role),
    async send(message) {
      const response = await fetch("/__mock/shares", { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ from: me(), ...message }) });
      if (!response.ok) throw new Error("The preview could not send the layout.");
      return (await response.json()) as { id: string };
    },
    subscribe(listener) {
      receive = listener;
      refresh();
      return () => { receive = undefined; refresh(); };
    },
    refresh,
  };
}
