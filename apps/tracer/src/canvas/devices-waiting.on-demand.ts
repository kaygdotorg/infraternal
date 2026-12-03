// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Devices waiting to be approved (#580): one Inbox line per phone or tablet that asked to join, for the people who may
 * approve it.
 *
 * Each line names the device and, opened, shows the three match words its screen shows, with Review. Review opens the
 * approval page for that entry; nothing is approved from the Inbox itself. The server keeps the list and answers only a
 * person who may approve, so anyone else gets a refusal, which withdraws the lines and ends the asking. A request ends
 * after ten minutes, so a visible page asks every fifteen seconds, and at once when the tab comes back.
 */
import { deviceIcon } from "../../../../packages/ui/src/settings-panels";
import type { InboxItem } from "../../../../packages/ui/src/inbox";
import type { CoreScreen } from "../core-screen";
import { existingInbox, inboxFor } from "./inbox-host";

/** One waiting phone or tablet, as the server lists it. */
export interface WaitingDevice {
  /** The entry's identifier; the approval page names the request with it. */
  request: string;
  /** The name the device asked under (letters, digits, periods, underscores and hyphens). */
  name: string;
  /** The words its screen shows. */
  match_words: string[];
}

/** The one call the Inbox needs; the product talks to the server, the test double to a list in memory. */
export interface DevicesWaitingService {
  /** The waiting devices, newest first. Rejects with a {@link DevicesWaitingError} when the server refuses. */
  list(): Promise<WaitingDevice[]>;
}

/** A refusal with the response status, so "not yours" can end the asking while a failed fetch just tries again later. */
export class DevicesWaitingError extends Error {
  /** `status` is the HTTP status of the answer. */
  constructor(readonly status: number) { super("Couldn't load the waiting devices."); }
}

/** Whether a listed entry has the exact shape the page may show; anything else is left out. */
function isWaitingDevice(value: unknown): value is WaitingDevice {
  const device = value as Partial<WaitingDevice> | null;
  return typeof device?.request === "string" && /^[A-Za-z0-9_-]{43}$/.test(device.request)
    && typeof device.name === "string" && /^[A-Za-z0-9._-]{1,128}$/.test(device.name)
    && Array.isArray(device.match_words) && device.match_words.length === 3
    && device.match_words.every((word) => typeof word === "string" && /^[a-z]{3,8}$/.test(word));
}

/** The product's service: a same-origin POST with the browser session. */
export function serverDevicesWaiting(): DevicesWaitingService {
  return {
    list: async () => {
      const response = await fetch("/auth/device-waiting", { method: "POST", credentials: "same-origin", cache: "no-store", headers: { "content-type": "application/json" }, body: "{}" });
      if (!response.ok) throw new DevicesWaitingError(response.status);
      const answer = await response.json() as { devices?: unknown };
      return Array.isArray(answer.devices) ? answer.devices.filter(isWaitingDevice) : [];
    },
  };
}

/** How often a visible page asks again. A person is holding the device, so the line should appear soon after it asks. */
const POLL_MS = 15_000;
/** The first ask waits for the first screen to paint. */
const FIRST_MS = 1500;

/** The Inbox item of one waiting device. */
export function waitingDeviceItem(device: WaitingDevice, review: (device: WaitingDevice) => void): InboxItem {
  return {
    id: `device-waiting:${device.request}`,
    icon: deviceIcon("phone"),
    title: `${device.name} is waiting`,
    body: "This device asked to join. Approve it only if its screen shows these words.",
    details: [device.match_words.join("  ")],
    actions: [{ label: "Review", primary: true, run: () => review(device) }],
  };
}

/**
 * Open the approval page of one entry. The page reads the entry from the address once and removes it, as it does for a
 * link; replacing the address first keeps the browser's history as it was.
 */
function openApproval(device: WaitingDevice): void {
  history.replaceState(history.state, "", `${location.pathname}${location.search}#waiting=${device.request}`);
  location.reload();
}

/** The running Inbox source: ask now, or stop. */
export interface DevicesWaitingInbox {
  /** Asks the server now and republishes. */
  refresh(): Promise<void>;
  dispose(): void;
}

/** Start the Inbox source: the first ask after the first paint, then on tab returns and a timer. */
export function createDevicesWaitingInbox(core: CoreScreen, service: DevicesWaitingService, review: (device: WaitingDevice) => void = openApproval, pollWhileVisible = true): DevicesWaitingInbox {
  let stopped = false;
  let disposed = false;
  let running: Promise<void> | undefined;
  const publish = (devices: readonly WaitingDevice[]): void => {
    const items = devices.map((device) => waitingDeviceItem(device, review));
    const inbox = items.length ? inboxFor(core) : existingInbox(core);
    inbox?.set("devices-waiting", items);
  };
  const refresh = (): Promise<void> => running ??= (async () => {
    if (stopped || disposed) return;
    try {
      const devices = await service.list();
      if (!disposed) publish(devices);
    } catch (error) {
      // Not theirs to approve, or no session: asking again cannot change that. Anything else is a network or server
      // hiccup: keep what is shown and ask again later.
      if (error instanceof DevicesWaitingError && (error.status === 401 || error.status === 403) && !disposed) { stopped = true; publish([]); }
    }
  })().finally(() => { running = undefined; });
  const askIfVisible = (): void => { if (document.visibilityState === "visible") void refresh(); };
  const first = window.setTimeout(askIfVisible, FIRST_MS);
  const poll = pollWhileVisible ? window.setInterval(askIfVisible, POLL_MS) : undefined;
  document.addEventListener("visibilitychange", askIfVisible);
  return {
    refresh,
    dispose() {
      disposed = true; window.clearTimeout(first); window.clearInterval(poll);
      document.removeEventListener("visibilitychange", askIfVisible);
      existingInbox(core)?.set("devices-waiting", []);
    },
  };
}
