// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise the product tab after enrollment finishes and its final reply is lost. */
import { expect, test } from "bun:test";
import type { Request } from "./channel";
import { requestBrowserProfile } from "./tab";

/** Receive the tab's outgoing port without creating a real browser or network request. */
function productPortFixture() {
  const origin = "https://product.example.test";
  const previousWindow = Object.getOwnPropertyDescriptor(globalThis, "window");
  const previousLocation = Object.getOwnPropertyDescriptor(globalThis, "location");
  const opened: Array<{ request: Request; worker: MessagePort }> = [];
  Object.defineProperty(globalThis, "window", {
    configurable: true,
    value: {
      postMessage({ request }: { request: Request }, target: string, [worker]: MessagePort[]) {
        expect(target).toBe(origin);
        opened.push({ request, worker: worker! });
      },
    },
  });
  Object.defineProperty(globalThis, "location", { configurable: true, value: { origin } });
  return {
    next() { return opened.shift()!; },
    restore() {
      for (const [name, previous] of [["window", previousWindow], ["location", previousLocation]] as const) {
        if (previous) Object.defineProperty(globalThis, name, previous);
        else Reflect.deleteProperty(globalThis, name);
      }
    },
  };
}

test("sign-out carries the prepared profile even if the worker finished and its final reply was lost", async () => {
  const fixture = productPortFixture();
  const id = "p".repeat(43);
  try {
    const enrollment = requestBrowserProfile({ type: "redeem", ticket: "t".repeat(43) });
    const { worker } = fixture.next();
    const confirmed = Promise.withResolvers<unknown>();
    worker.onmessage = ({ data }) => confirmed.resolve(data);
    worker.postMessage({ type: "prepared", id });
    expect(await confirmed.promise).toEqual({ type: "confirm", id });

    // The worker committed and closed. Only the closure reached this tab.
    worker.postMessage({ type: "closed" });
    await expect(enrollment).rejects.toThrow("Browser profile action refused");
    worker.close();

    const signOut = requestBrowserProfile({ type: "signed-out" });
    const stop = fixture.next();
    stop.worker.postMessage({ type: "result", result: {} });
    await signOut;
    stop.worker.close();
    expect(stop.request).toEqual({ type: "signed-out", id });

    const unrelated = requestBrowserProfile({ type: "signed-out" });
    const next = fixture.next();
    next.worker.postMessage({ type: "result", result: {} });
    await unrelated;
    next.worker.close();
    expect(next.request).toEqual({ type: "signed-out" });
  } finally {
    fixture.restore();
  }
});
