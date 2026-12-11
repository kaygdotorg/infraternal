// SPDX-License-Identifier: AGPL-3.0-only
/** Exercise enrollment recovery and sign-out through the product tab. */
import { expect, test } from "bun:test";
import type { Request } from "./channel";
import { ExtensionTerminalSocket, requestBrowserProfile } from "./tab";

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

test("a Disconnect of the prepared profile clears it, so a later sign-out does not name it again (#784)", async () => {
  const fixture = productPortFixture();
  const id = "d".repeat(43);
  try {
    const enrollment = requestBrowserProfile({ type: "redeem", ticket: "t".repeat(43) });
    const { worker } = fixture.next();
    const confirmed = Promise.withResolvers<unknown>();
    worker.onmessage = ({ data }) => confirmed.resolve(data);
    worker.postMessage({ type: "prepared", id });
    await confirmed.promise;
    worker.postMessage({ type: "closed" });
    await expect(enrollment).rejects.toThrow("Browser profile action refused");
    worker.close();

    const disconnect = requestBrowserProfile({ type: "disconnect", id });
    const stop = fixture.next();
    stop.worker.postMessage({ type: "result", result: {} });
    await disconnect;
    stop.worker.close();

    const signOut = requestBrowserProfile({ type: "signed-out" });
    const next = fixture.next();
    next.worker.postMessage({ type: "result", result: {} });
    await signOut;
    next.worker.close();
    expect(next.request).toEqual({ type: "signed-out" });
  } finally {
    fixture.restore();
  }
});

/** Exercise the actual page bridge with a fixed server status and a mock worker. */
async function identityWithStatus(status: number) {
  const requests: Request[] = [];
  const ports: MessagePort[] = [];
  const id = "p".repeat(43);
  const origin = "https://product.example.test";
  const previous = Object.getOwnPropertyDescriptors(globalThis);
  Object.defineProperties(globalThis, {
    location: { configurable: true, value: { origin } },
    window: { configurable: true, value: {
      postMessage({ request }: { request: Request }, _origin: string, [port]: MessagePort[]) {
        requests.push(request);
        ports.push(port!);
        port!.postMessage({ type: "result", result: request.type === "status" ? { id } : { publicKey: "public" } });
      },
    } },
    fetch: { configurable: true, writable: true, value: async (path: string, init: RequestInit) => {
      expect(path).toBe("/v1/mesh/browser-extension/status");
      expect(init.credentials).toBe("same-origin");
      expect(init.body).toBe(JSON.stringify({ id }));
      return new Response(null, { status });
    } },
  });
  try {
    if (status === 503) {
      await expect(requestBrowserProfile({ type: "identity" })).rejects.toThrow("Could not check the browser profile");
    } else {
      expect(await requestBrowserProfile({ type: "identity" })).toEqual({ publicKey: "public" });
    }
    return requests;
  } finally {
    for (const port of ports) port.close();
    for (const name of ["location", "window", "fetch"] as const) {
      const descriptor = previous[name];
      if (descriptor) Object.defineProperty(globalThis, name, descriptor);
      else Reflect.deleteProperty(globalThis, name);
    }
  }
}

test("an unknown saved profile is replaced before the tab requests approval", async () => {
  expect(await identityWithStatus(404)).toEqual([{ type: "status" }, { type: "identity", staleId: "p".repeat(43) }]);
});

test("a live profile or a temporary server failure does not trigger replacement", async () => {
  expect(await identityWithStatus(200)).toEqual([{ type: "status" }, { type: "identity" }]);
  expect(await identityWithStatus(503)).toEqual([{ type: "status" }]);
});

test("an acknowledged request waits past the bridge deadline for a worker that is still waking", async () => {
  const fixture = productPortFixture();
  try {
    const status = requestBrowserProfile({ type: "status" });
    const { worker } = fixture.next();
    worker.postMessage({ type: "bridged" });
    // Longer than the 2.5 s bridge deadline: without the acknowledgement this would read as "no extension".
    await new Promise((resolve) => setTimeout(resolve, 3000));
    worker.postMessage({ type: "result", result: { paused: true } });
    expect(await status).toEqual({ paused: true });
  } finally {
    fixture.restore();
  }
}, 10_000);

test("no acknowledgement within the bridge deadline means no extension on this page", async () => {
  const fixture = productPortFixture();
  try {
    const status = requestBrowserProfile({ type: "status" });
    fixture.next();
    await expect(status).rejects.toThrow("Browser extension unavailable");
  } finally {
    fixture.restore();
  }
}, 10_000);

test("a refused terminal socket closes with the extension's reason word, and only a listed one (#893)", async () => {
  const fixture = productPortFixture();
  try {
    for (const [sent, seen] of [["permission", "permission"], ["links_full", "unavailable"], [7, "unavailable"], [undefined, ""]] as const) {
      const socket = new ExtensionTerminalSocket("p".repeat(43), "t".repeat(43), "0b7c2f3e-5a1d-4c8e-9f60-1d2e3f4a5b6c");
      const { worker } = fixture.next();
      const closed = Promise.withResolvers<CloseEvent>();
      socket.onclose = (event) => closed.resolve(event);
      worker.postMessage(sent === undefined ? { type: "closed" } : { type: "closed", reason: sent });
      expect((await closed.promise).reason).toBe(seen);
      worker.close();
    }
  } finally {
    fixture.restore();
  }
});
