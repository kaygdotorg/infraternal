/**
 * The three ways the app can be "offline", and the one sentence each of them shows (#769, research/offline-first/REPORT.md
 * section 1). Every place that has to say "this needs a connection" takes its words from here, so a button, a menu row
 * and the start-up card never describe the same situation in different words.
 *
 * - **No network:** the device itself has no connection (airplane mode, Wi-Fi off). Nothing outside the device can
 *   be reached.
 * - **Server unreachable:** the device has a network, but the server does not answer: it is down, blocked, or the
 *   network accepts the connection and never replies ("lie-fi"). Mesh links that already exist keep working (D416),
 *   which is why the sentence says so.
 * - **Machine unreachable:** the server answers, but the one machine an action needs is not online.
 *
 *   const reason = offlineReason();            // "no-network" or "server-unreachable"
 *   lede.textContent = offlineSentence(reason);
 *   button.title = offlineSentence("machine-unreachable", { machine: "build01", lastSeen: "14:02" });
 *
 * The browser's `navigator.onLine` is only trusted in one direction: `false` reliably means "no network", while `true`
 * only means "some interface is up", so a failed request with `onLine === true` is the server's side.
 */

/** Which of the three offline cases applies. */
export type OfflineReason = "no-network" | "server-unreachable" | "machine-unreachable";

/** What the machine sentence needs: the machine's name and, when known, when it was last seen (already formatted). */
export interface MachineDetail {
  /** The machine's display name, for example `build01`. */
  machine: string;
  /** When the server last heard from it, as the person reads it (for example `14:02`); left out when never seen. */
  lastSeen?: string;
}

/**
 * The sentence for `reason`. The machine case needs `detail`; without it the sentence falls back to "this machine".
 * The words are the report's (section 1), so keep them in step with it.
 */
export function offlineSentence(reason: OfflineReason, detail?: MachineDetail): string {
  switch (reason) {
    case "no-network":
      return "Needs a connection.";
    case "server-unreachable":
      return "Needs the server, which is not reachable. Your machines keep working.";
    case "machine-unreachable": {
      const name = detail?.machine.trim() || "this machine";
      return detail?.lastSeen ? `Needs ${name} to be online. Last seen ${detail.lastSeen}.` : `Needs ${name} to be online.`;
    }
  }
}

/**
 * Which case applies when a request to the server failed or got no answer: "no-network" when the browser knows it has
 * no connection, otherwise "server-unreachable". `online` defaults to `navigator.onLine` (true where it is unknown).
 */
export function offlineReason(online: boolean = typeof navigator === "undefined" ? true : navigator.onLine !== false): Exclude<OfflineReason, "machine-unreachable"> {
  return online ? "server-unreachable" : "no-network";
}
