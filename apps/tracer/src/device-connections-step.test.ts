// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Setup's "Set up device connections" card (#1073): its words, and what its two buttons do.
 *
 * - The words say device, never host or machine (D469), name no keys or certificates, use no middle dot, and the
 *   title is the exact phrase the terminal sends the person to look for.
 * - "Confirm with passkey" runs one ceremony at a time; success goes on once, a failure stays with its reason.
 * - "Not now" ends setup; a card the page stopped does nothing more, even when a ceremony it started ends later.
 *
 * The unit suite has no DOM, so the card is mounted into a small stand-in that knows the few calls it makes.
 */
import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { DEVICE_CONNECTIONS_BODY, DEVICE_CONNECTIONS_CHECKING, DEVICE_CONNECTIONS_CONFIRM, DEVICE_CONNECTIONS_NO_ANSWER, DEVICE_CONNECTIONS_RETRY, DEVICE_CONNECTIONS_TITLE, mountDeviceConnectionsStep, type DeviceConnectionsResult } from "./device-connections-step.on-demand";
import { OWN_DEVICE_BODY } from "./own-device-step.on-demand";

/** One element of the stand-in: the fields and calls the card uses. */
class FakeElement {
  textContent = "";
  hidden = false;
  disabled = false;
  readonly attributes = new Set<string>();
  readonly listeners = new Map<string, Array<{ fn: (event: { detail: number }) => void; signal: AbortSignal | undefined }>>();
  readonly span?: FakeElement;
  /** A plain element; the confirm button also gets the `span` that holds its words. */
  constructor(withSpan = false) { if (withSpan) this.span = new FakeElement(); }
  /** Keeps the listener with its abort signal, so {@link click} skips it once the card stopped. */
  addEventListener(type: string, fn: (event: { detail: number }) => void, options?: { signal?: AbortSignal }): void {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), { fn, signal: options?.signal }]);
  }
  /** Sets or clears a boolean attribute such as `aria-busy`. */
  toggleAttribute(name: string, on: boolean): void { if (on) this.attributes.add(name); else this.attributes.delete(name); }
  /** Focus has nothing to show here. */
  focus(): void {}
  /** The only inner element the card asks for is the confirm button's `span`. */
  querySelector(): FakeElement | undefined { return this.span; }
  /** The setup step row asks its list for its dots; the stand-in draws none (its markup is checked in setup-steps.test.ts). */
  querySelectorAll(): FakeElement[] { return []; }
  /** A press: `detail` is 1 for a pointer and 0 for the keyboard, as in a browser. */
  click(detail = 1): void {
    if (this.disabled) return;
    for (const { fn, signal } of this.listeners.get("click") ?? []) if (!signal?.aborted) fn({ detail });
  }
}

/** The card's host: `innerHTML` is taken as given, and each id the card asks for gets its own element. */
function fakeHost(): { host: HTMLElement; byId: (id: string) => FakeElement } {
  const elements = new Map<string, FakeElement>();
  const byId = (id: string): FakeElement => {
    if (!elements.has(id)) {
      const element = new FakeElement(id === "device-connections-confirm");
      // The markup draws the error line with `hidden`.
      element.hidden = id === "device-connections-error";
      elements.set(id, element);
    }
    return elements.get(id)!;
  };
  const host = { innerHTML: "", querySelector: (selector: string) => byId(selector.replace(/^#/, "")) };
  return { host: host as unknown as HTMLElement, byId };
}

/** A ceremony the test ends by hand, and how many times it was started. */
function heldCeremony(): { confirm: () => Promise<DeviceConnectionsResult>; end: (result: DeviceConnectionsResult) => Promise<void>; started: () => number } {
  let started = 0;
  let resolve: ((result: DeviceConnectionsResult) => void) | undefined;
  return {
    confirm: () => { started += 1; return new Promise((done) => { resolve = done; }); },
    end: async (result) => { resolve?.(result); await Promise.resolve(); await Promise.resolve(); },
    started: () => started,
  };
}

test("the card's words say device, name no keys, use no middle dot, and match the terminal's phrase", () => {
  for (const text of [DEVICE_CONNECTIONS_TITLE, DEVICE_CONNECTIONS_BODY, DEVICE_CONNECTIONS_CONFIRM, DEVICE_CONNECTIONS_CHECKING, DEVICE_CONNECTIONS_NO_ANSWER, DEVICE_CONNECTIONS_RETRY, OWN_DEVICE_BODY, "Not now"]) {
    expect(text).not.toMatch(/\b(hosts?|machines?|certificates?|CA|keys?|agent)\b/i);
    expect(text).not.toContain("\u00b7");
    expect(text).not.toContain("\u2014");
  }
  expect(DEVICE_CONNECTIONS_BODY).toContain("devices");
  // The terminal's own words (up_server_device.rs drive): "finish \"Set up device connections\"".
  const terminal = readFileSync(join(import.meta.dir, "../../../crates/infraternal/src/up_server_device.rs"), "utf8");
  expect(terminal).toContain(`finish \\"${DEVICE_CONNECTIONS_TITLE}\\"`);
  // The next card sends the person back to the waiting terminal, whose prompt asks for Enter.
  expect(OWN_DEVICE_BODY).toContain("press Enter");
  expect(terminal).toContain("press Enter here");
});

test("a confirmed passkey goes on once, and a second press during the ceremony starts nothing", async () => {
  const { host, byId } = fakeHost();
  const ceremony = heldCeremony();
  let done = 0;
  mountDeviceConnectionsStep(host, { retry: () => undefined, confirm: ceremony.confirm, done: () => { done += 1; }, finish: () => { throw new Error("not now was not pressed"); } });
  expect(byId("device-connections-title").textContent).toBe(DEVICE_CONNECTIONS_TITLE);
  const confirm = byId("device-connections-confirm");
  expect(confirm.span?.textContent).toBe(DEVICE_CONNECTIONS_CONFIRM);
  confirm.click();
  expect(confirm.disabled).toBe(true);
  expect(byId("device-connections-later").disabled).toBe(true);
  expect(confirm.attributes.has("aria-busy")).toBe(true);
  confirm.click();
  expect(ceremony.started()).toBe(1);
  await ceremony.end({ ok: true });
  expect(done).toBe(1);
  confirm.disabled = false;
  confirm.click();
  expect(ceremony.started()).toBe(1);
});

test("a failed passkey stays on the card with its reason, and the next press tries again", async () => {
  const { host, byId } = fakeHost();
  const ceremony = heldCeremony();
  let done = 0;
  mountDeviceConnectionsStep(host, { retry: () => undefined, confirm: ceremony.confirm, done: () => { done += 1; }, finish: () => undefined });
  const confirm = byId("device-connections-confirm");
  const error = byId("device-connections-error");
  confirm.click();
  await ceremony.end({ ok: false, message: "Passkey confirmation did not finish. Try again." });
  expect(done).toBe(0);
  expect(error.hidden).toBe(false);
  expect(error.textContent).toBe("Passkey confirmation did not finish. Try again.");
  expect(confirm.disabled).toBe(false);
  expect(byId("device-connections-later").disabled).toBe(false);
  confirm.click();
  expect(error.hidden).toBe(true);
  expect(ceremony.started()).toBe(2);
  await ceremony.end({ ok: true });
  expect(done).toBe(1);
});

test("Not now ends setup, instantly from the keyboard, and only once", () => {
  const { host, byId } = fakeHost();
  const finished: boolean[] = [];
  mountDeviceConnectionsStep(host, { retry: () => undefined, confirm: async () => ({ ok: true }), done: () => undefined, finish: (instant) => { finished.push(instant); } });
  const later = byId("device-connections-later");
  later.click(0);
  later.click(1);
  expect(finished).toEqual([true]);
});

test("a card the page stopped ignores a failure that ends afterwards", async () => {
  const { host, byId } = fakeHost();
  const ceremony = heldCeremony();
  let done = 0;
  const stop = mountDeviceConnectionsStep(host, { retry: () => undefined, confirm: ceremony.confirm, done: () => { done += 1; }, finish: () => undefined });
  byId("device-connections-confirm").click();
  stop();
  await ceremony.end({ ok: false, message: "late" });
  expect(done).toBe(0);
  expect(byId("device-connections-error").hidden).toBe(true);
  expect(byId("device-connections-error").textContent).toBe("");
});

// Its own card and its own ceremony: a promise settles once, so a success after a failure on the same ceremony would
// never arrive, and the guard on the success path would go untested.
test("a card the page stopped ignores a success that ends afterwards", async () => {
  const { host, byId } = fakeHost();
  const ceremony = heldCeremony();
  let done = 0;
  const stop = mountDeviceConnectionsStep(host, { retry: () => undefined, confirm: ceremony.confirm, done: () => { done += 1; }, finish: () => undefined });
  byId("device-connections-confirm").click();
  stop();
  await ceremony.end({ ok: true });
  expect(ceremony.started()).toBe(1);
  expect(done).toBe(0);
});

test("while the server's answer is slow, the card says it is checking, with the button off and Not now on", () => {
  const { host, byId } = fakeHost();
  let started = 0;
  mountDeviceConnectionsStep(host, { retry: () => undefined, confirm: async () => { started += 1; return { ok: true }; }, done: () => undefined, finish: () => undefined }, { kind: "checking" });
  const confirm = byId("device-connections-confirm");
  expect(confirm.span?.textContent).toBe(DEVICE_CONNECTIONS_CHECKING);
  expect(confirm.disabled).toBe(true);
  expect(confirm.attributes.has("aria-busy")).toBe(true);
  expect(byId("device-connections-later").disabled).toBe(false);
  confirm.disabled = false;
  confirm.click();
  expect(started).toBe(0);
});

test("when the server did not answer, the card says so and Try again asks again instead of starting a passkey", () => {
  const { host, byId } = fakeHost();
  let started = 0;
  let retried = 0;
  mountDeviceConnectionsStep(host, { retry: () => { retried += 1; }, confirm: async () => { started += 1; return { ok: true }; }, done: () => undefined, finish: () => undefined }, { kind: "no-answer" });
  const confirm = byId("device-connections-confirm");
  const error = byId("device-connections-error");
  expect(error.hidden).toBe(false);
  expect(error.textContent).toBe(DEVICE_CONNECTIONS_NO_ANSWER);
  expect(confirm.span?.textContent).toBe(DEVICE_CONNECTIONS_RETRY);
  expect(confirm.disabled).toBe(false);
  confirm.click();
  confirm.click();
  expect(retried).toBe(1);
  expect(started).toBe(0);
});

test("the title says Set up on a fresh server and Unlock on one whose device connections exist", () => {
  const fresh = fakeHost();
  mountDeviceConnectionsStep(fresh.host, { retry: () => undefined, confirm: async () => ({ ok: true }), done: () => undefined, finish: () => undefined }, { kind: "ready", initialized: false });
  expect(fresh.byId("device-connections-title").textContent).toBe("Set up device connections");
  const restarted = fakeHost();
  mountDeviceConnectionsStep(restarted.host, { retry: () => undefined, confirm: async () => ({ ok: true }), done: () => undefined, finish: () => undefined }, { kind: "ready", initialized: true });
  expect(restarted.byId("device-connections-title").textContent).toBe("Unlock device connections");
});
