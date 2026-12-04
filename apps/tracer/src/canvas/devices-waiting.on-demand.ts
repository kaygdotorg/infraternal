// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Devices waiting to be approved (#580): one Inbox line per phone or tablet that asked to join, for the people who may
 * approve it.
 *
 * Each line names the device and, opened, shows the three match words its screen shows, with Review. Review opens the
 * approval page for that entry; nothing is approved from the Inbox itself. The server keeps the list and answers only a
 * person who may approve. The connection signals list changes. A visible tab also wakes once at the next deadline.
 */
import { deviceIcon } from "../../../../packages/ui/src/settings-panels";
import type { InboxItem } from "../../../../packages/ui/src/inbox";
import type { CoreScreen } from "../core-screen";
import { existingInbox, inboxFor } from "./inbox-host";
import { coalesceInboxReads } from "./inbox-refresh";

/** One waiting phone or tablet, as the server lists it. */
export interface WaitingDevice {
  /** The entry's identifier; the approval page names the request with it. */
  request: string;
  /** The name the device asked under (letters, digits, periods, underscores and hyphens). */
  name: string;
  /** The words its screen shows. */
  match_words: string[];
  /** Seconds until the server excludes this pending entry. */
  expires_in: number;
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
    && typeof device.expires_in === "number" && Number.isInteger(device.expires_in) && device.expires_in > 0 && device.expires_in <= 600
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

/** Read the waiting list on demand and keep one foreground deadline for its pending entries. */
export function createDevicesWaitingInbox(core: CoreScreen, service: DevicesWaitingService, review: (device: WaitingDevice) => void = openApproval): DevicesWaitingInbox {
  let disposed = false;
  let entries: { device: WaitingDevice; deadline: number }[] = [];
  let expiry: number | undefined;
  /** Publish live rows and replace the timer with the earliest pending deadline. */
  const publish = (): void => {
    window.clearTimeout(expiry);
    expiry = undefined;
    const now = performance.now();
    entries = entries.filter((entry) => entry.deadline > now);
    const items = entries.map(({ device }) => waitingDeviceItem(device, review));
    const inbox = items.length ? inboxFor(core) : existingInbox(core);
    inbox?.set("devices-waiting", items);
    if (entries.length && document.visibilityState === "visible") {
      expiry = window.setTimeout(() => {
        publish();
        void refresh();
      }, Math.ceil(Math.min(...entries.map(({ deadline }) => deadline)) - now));
    }
  };
  const refresh = coalesceInboxReads(async () => {
    if (disposed || document.visibilityState !== "visible") return;
    try {
      const devices = await service.list();
      if (disposed || document.visibilityState !== "visible") return;
      const now = performance.now();
      entries = devices.map((device) => ({ device, deadline: now + device.expires_in * 1000 }));
      publish();
    } catch (error) {
      if (disposed) return;
      if (error instanceof DevicesWaitingError && (error.status === 401 || error.status === 403)) entries = [];
      publish();
    }
  });
  /** Drop the timer in the background and retire elapsed rows on return. */
  const onVisibility = (): void => {
    if (document.visibilityState === "visible") publish();
    else {
      window.clearTimeout(expiry);
      expiry = undefined;
    }
  };
  document.addEventListener("visibilitychange", onVisibility);
  return {
    refresh,
    dispose() {
      disposed = true;
      window.clearTimeout(expiry);
      document.removeEventListener("visibilitychange", onVisibility);
      existingInbox(core)?.set("devices-waiting", []);
    },
  };
}
