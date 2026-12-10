// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Tests for the extension's terminal opener (#784 U7a): what it asks the server for, what it signs, and when it refuses.
 * The mesh socket itself is a stand-in here; the browser-peer package has its own tests, and the headed proof runs the
 * real one.
 */
import { expect, test } from "bun:test";
import { FirstPins } from "../../../packages/browser-peer/src/index";
import { createOpener, type OpenerDeps } from "./opener";

/** The chosen server. */
const origin = "https://ssh.example.org";
/** The one-use terminal ticket the tab passed in. */
const ticket = "t".repeat(43);
/** The host the terminal runs on. */
const host = "0b7c2f3e-5a1d-4c8e-9f60-1d2e3f4a5b6c";
/** The same host id as the 16 bytes a pin names. */
const hostBytes = Uint8Array.from(host.replaceAll("-", "").match(/../g)!.map((pair) => parseInt(pair, 16)));
/** A terminal session the tab asks to re-attach. */
const session = "6a5b4c3d-2e1f-4a0b-8c9d-0e1f2a3b4c5d";
/** A stand-in for the node's 1,984-byte composite identity key. */
const identity = new Uint8Array(1_984).fill(7);
/** Where the packaged WASM lives inside the extension. */
const wasmUrl = "chrome-extension://abc/infraternal_browser_peer_bg.wasm";

/** Base64 as the server writes it in the pin reply. */
const b64 = (bytes: Uint8Array): string => btoa(String.fromCharCode(...bytes));

/** One recorded request: its URL, its options and the body text. */
interface Seen { url: string; init: RequestInit | undefined }

/**
 * Build an opener with a recording fetch and a mesh-socket stand-in that drives the lease fetch the way the real one
 * does (the WASM first, then the lease), then reports what it was given.
 */
function fixture(pin: { status?: number; hostId?: Uint8Array; reply?: () => Response; pins?: FirstPins } = {}) {
  const seen: Seen[] = [];
  const proofs: Array<[string, string]> = [];
  let options: Parameters<OpenerDeps["openSocket"]>[0] | undefined;
  const deps: OpenerDeps = {
    wasmUrl,
    ...(pin.pins ? { pins: pin.pins } : {}),
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ url: String(input), init });
      if (String(input).endsWith("/v1/mesh/browser-extension/pin")) {
        if (pin.reply) return pin.reply();
        return Response.json({ host_id: b64(pin.hostId ?? hostBytes), identity: b64(identity) }, { status: pin.status ?? 200 });
      }
      return new Response("ok");
    }) as typeof fetch,
    openSocket: (async (given) => {
      options = given;
      await given!.fetchImpl!(wasmUrl);
      await given!.fetchImpl!(new URL("/v1/mesh/browser-lease", given!.serverOrigin).toString(), {
        method: "POST", credentials: given!.credentials ?? "same-origin", headers: { "content-type": "application/json" },
        body: JSON.stringify({ wg_public_key: "k", target_host_id: given!.targetHostId, session_id: given!.sessionId }),
      });
      return { readyState: 1, onmessage: null, onclose: null, onerror: null, send() {}, close() {} } as never;
    }) as OpenerDeps["openSocket"],
  };
  const prove = async (action: "pin" | "lease", body: string): Promise<string> => {
    proofs.push([action, body]);
    return `proof-${action}`;
  };
  return { open: createOpener(deps), seen, proofs, options: () => options, prove };
}

/** Read a header from a recorded request, whatever form its headers took. */
const header = (seen: Seen, name: string): string | null => new Headers(seen.init?.headers).get(name);

test("the opener pins the host with a signed request, then signs the exact lease body (#784 U7a)", async () => {
  const run = fixture();
  await run.open(origin, { ticket, host, session }, run.prove, new AbortController().signal);

  const [pin, wasm, lease] = run.seen as [Seen, Seen, Seen];
  // 1. The pin: a POST to the extension route, signed over its exact body, with no cookies.
  expect(pin.url).toBe(`${origin}/v1/mesh/browser-extension/pin`);
  expect(pin.init?.method).toBe("POST");
  expect(pin.init?.credentials).toBe("omit");
  expect(pin.init?.redirect).toBe("error");
  expect(pin.init?.body).toBe(JSON.stringify({ host_id: host }));
  expect(header(pin, "authorization")).toBe(`Infraternal-Extension ${ticket}`);
  expect(header(pin, "x-infraternal-proof")).toBe("proof-pin");
  // 2. The packaged WASM is fetched as it is: no ticket, no proof.
  expect(wasm.url).toBe(wasmUrl);
  expect(header(wasm, "authorization")).toBeNull();
  // 3. The lease carries the ticket and a proof over exactly the bytes sent.
  expect(lease.url).toBe(`${origin}/v1/mesh/browser-lease`);
  expect(lease.init?.credentials).toBe("omit");
  expect(header(lease, "authorization")).toBe(`Infraternal-Extension ${ticket}`);
  expect(header(lease, "x-infraternal-proof")).toBe("proof-lease");
  expect(header(lease, "content-type")).toBe("application/json");
  expect(lease.init?.redirect).toBe("error");
  expect(run.proofs).toEqual([["pin", pin.init?.body as string], ["lease", lease.init?.body as string]]);

  // The socket is opened against the chosen server with the pinned key, never with cookies.
  const options = run.options()!;
  expect(options.serverOrigin).toBe(origin);
  expect(options.wasmUrl).toBe(wasmUrl);
  expect(options.credentials).toBe("omit");
  expect(options.targetHostId).toBe(host);
  expect(options.sessionId).toBe(session);
  expect(options.nodeHostId).toEqual(hostBytes);
  expect(options.nodeIdentity).toEqual(identity);
});

test("a pin for another host, a refused pin or a malformed key never opens a socket", async () => {
  const other = fixture({ hostId: new Uint8Array(16).fill(1) });
  await expect(other.open(origin, { ticket, host }, other.prove, new AbortController().signal)).rejects.toThrow();
  expect(other.options()).toBeUndefined();

  const refused = fixture({ status: 403 });
  await expect(refused.open(origin, { ticket, host }, refused.prove, new AbortController().signal)).rejects.toThrow();
  expect(refused.options()).toBeUndefined();

  const short = fixture({ hostId: hostBytes.subarray(0, 8) });
  await expect(short.open(origin, { ticket, host }, short.prove, new AbortController().signal)).rejects.toThrow();
  expect(short.options()).toBeUndefined();
});

test("the socket's fetch refuses any address but the WASM and the lease", async () => {
  const run = fixture();
  let leaked: unknown;
  const deps: OpenerDeps = {
    wasmUrl,
    fetch: (async (input: RequestInfo | URL) => {
      if (String(input).endsWith("/pin")) return Response.json({ host_id: b64(hostBytes), identity: b64(identity) });
      leaked = input;
      return new Response("ok");
    }) as typeof fetch,
    openSocket: (async (given) => {
      await given!.fetchImpl!(`${origin}/v1/other`, { method: "POST", body: "{}" });
      return {} as never;
    }) as OpenerDeps["openSocket"],
  };
  await expect(createOpener(deps)(origin, { ticket, host }, run.prove, new AbortController().signal)).rejects.toThrow();
  expect(leaked).toBeUndefined();
});

test("an aborted open asks the server for nothing", async () => {
  const run = fixture();
  const abort = new AbortController();
  abort.abort();
  await expect(run.open(origin, { ticket, host }, run.prove, abort.signal)).rejects.toThrow();
  expect(run.seen).toEqual([]);
  expect(run.proofs).toEqual([]);
});

// Review fixes (#784 U7a, Neon P2 and P3).

test("a pin reply that is too big, not an object or a wrong-size key never opens a socket", async () => {
  const replies: Array<() => Response> = [
    // A real pin reply is about 2.7 kB; this one is padded past the 8 kB cap.
    () => Response.json({ host_id: b64(hostBytes), identity: b64(identity), pad: "x".repeat(16_384) }),
    () => Response.json(null),
    () => Response.json({ host_id: b64(hostBytes), identity: b64(identity.subarray(0, 32)) }),
    () => Response.json({ host_id: 7, identity: b64(identity) }),
    () => Response.json({ host_id: "not base64!", identity: b64(identity) }),
  ];
  for (const reply of replies) {
    const run = fixture({ reply });
    await expect(run.open(origin, { ticket, host }, run.prove, new AbortController().signal)).rejects.toThrow();
    expect(run.options()).toBeUndefined();
  }
});

test("the socket's fetch refuses a GET, a non-text body or a Request for the lease", async () => {
  const run = fixture();
  const attempts: Array<(fetchImpl: typeof fetch) => Promise<Response>> = [
    (f) => f(`${origin}/v1/mesh/browser-lease`, { method: "GET" }),
    (f) => f(`${origin}/v1/mesh/browser-lease`, { method: "POST", body: new Uint8Array([1]) }),
    (f) => f(new Request("https://elsewhere.example/v1/mesh/browser-lease", { method: "POST", body: "{}" })),
  ];
  for (const attempt of attempts) {
    let signedLease = false;
    const deps: OpenerDeps = {
      wasmUrl,
      fetch: (async (input: RequestInfo | URL) => {
        if (String(input).endsWith("/pin")) return Response.json({ host_id: b64(hostBytes), identity: b64(identity) });
        signedLease = true;
        return new Response("ok");
      }) as typeof fetch,
      openSocket: (async (given: { fetchImpl?: typeof fetch }) => attempt(given.fetchImpl!)) as never,
    };
    await expect(createOpener(deps)(origin, { ticket, host }, run.prove, new AbortController().signal)).rejects.toThrow();
    expect(signedLease).toBe(false);
  }
});

test("an abort that lands while the pin is answered opens no socket and signs no lease", async () => {
  const abort = new AbortController();
  const run = fixture({ reply: () => { abort.abort(); return Response.json({ host_id: b64(hostBytes), identity: b64(identity) }); } });
  await expect(run.open(origin, { ticket, host }, run.prove, abort.signal)).rejects.toThrow();
  expect(run.options()).toBeUndefined();
  expect(run.proofs.map(([action]) => action)).toEqual(["pin"]);
});

test("a pin that never answers ends at the opener's own deadline", async () => {
  const run = fixture();
  const deps: OpenerDeps = {
    wasmUrl,
    pinTimeoutMs: 20,
    fetch: ((_input: RequestInfo | URL, init?: RequestInit) => new Promise<Response>((_resolve, reject) => {
      init?.signal?.addEventListener("abort", () => reject(init.signal!.reason), { once: true });
    })) as typeof fetch,
    openSocket: (async () => { throw new Error("no socket expected"); }) as never,
  };
  const started = performance.now();
  await expect(createOpener(deps)(origin, { ticket, host }, run.prove, new AbortController().signal)).rejects.toThrow();
  expect(performance.now() - started).toBeLessThan(5_000);
});

test("an opener called with a host or session that is not a lower-case UUID asks for nothing", async () => {
  for (const bad of [{ ticket, host: "zz".repeat(18) }, { ticket, host: host.toUpperCase() }, { ticket, host, session: "x" }]) {
    const run = fixture();
    await expect(run.open(origin, bad, run.prove, new AbortController().signal)).rejects.toThrow();
    expect(run.seen).toEqual([]);
    expect(run.proofs).toEqual([]);
  }
});

test("a host pinned once is not pinned again: a reconnect signs and sends only the lease (#784 U7a, Q-EXT3)", async () => {
  const pins = new FirstPins();
  const first = fixture({ pins });
  await first.open(origin, { ticket, host }, first.prove, new AbortController().signal);
  expect(first.proofs.map(([action]) => action)).toEqual(["pin", "lease"]);

  // A later open of the same host on the same server, as after the tab hid and came back.
  const later = fixture({ pins, status: 500 });
  await later.open(origin, { ticket, host, session }, later.prove, new AbortController().signal);
  expect(later.proofs.map(([action]) => action)).toEqual(["lease"]);
  expect(later.seen.some(({ url }) => url.endsWith("/v1/mesh/browser-extension/pin"))).toBe(false);
  // It rides the key from the first pin, whatever the server would answer now.
  expect(later.options()?.nodeIdentity).toEqual(identity);
});

test("the kept pin is per server: the same host id on another server is pinned there (#784 U7a)", async () => {
  const pins = new FirstPins();
  const first = fixture({ pins });
  await first.open(origin, { ticket, host }, first.prove, new AbortController().signal);
  const other = fixture({ pins });
  await other.open("https://other.example.org", { ticket, host }, other.prove, new AbortController().signal);
  expect(other.proofs.map(([action]) => action)).toEqual(["pin", "lease"]);
});

test("a refused pin is not kept: the next open pins again (#784 U7a)", async () => {
  const pins = new FirstPins();
  const refused = fixture({ pins, status: 403 });
  await expect(refused.open(origin, { ticket, host }, refused.prove, new AbortController().signal)).rejects.toThrow();
  const next = fixture({ pins });
  await next.open(origin, { ticket, host }, next.prove, new AbortController().signal);
  expect(next.proofs.map(([action]) => action)).toEqual(["pin", "lease"]);
});

/** A pin reply the test answers when it chooses; `answer` takes the status to reply with. */
function heldPin() {
  let answer: (status: number) => void = () => undefined;
  const reply = new Promise<Response>((resolve) => {
    answer = (status) => resolve(Response.json({ host_id: b64(hostBytes), identity: b64(identity) }, { status }));
  });
  return { reply: () => reply as unknown as Response, answer: (status: number) => answer(status) };
}

test("an open that joined another open's pin still opens when that other open is cancelled (#784 U7a)", async () => {
  const pins = new FirstPins();
  const held = heldPin();
  const first = fixture({ pins, reply: held.reply });
  const firstAbort = new AbortController();
  const firstOpen = first.open(origin, { ticket, host }, first.prove, firstAbort.signal).catch((error: unknown) => error);
  const second = fixture({ pins });
  const secondOpen = second.open(origin, { ticket, host }, second.prove, new AbortController().signal);
  await Promise.resolve();
  firstAbort.abort();
  expect(((await firstOpen) as DOMException).name).toBe("AbortError");
  held.answer(200);
  await secondOpen;
  // One pin request in all: the second open rode the first one's pin, which finished and is kept.
  expect(second.proofs.map(([action]) => action)).toEqual(["lease"]);
  expect(second.options()?.nodeIdentity).toEqual(identity);
});

test("an open whose shared pin was refused on another open's ticket tries once with its own (#784 U7a)", async () => {
  const pins = new FirstPins();
  const held = heldPin();
  const first = fixture({ pins, reply: held.reply });
  const firstOpen = first.open(origin, { ticket, host }, first.prove, new AbortController().signal).catch((error: unknown) => error);
  const second = fixture({ pins });
  const secondOpen = second.open(origin, { ticket, host }, second.prove, new AbortController().signal);
  await Promise.resolve();
  held.answer(401);
  expect(String(await firstOpen)).toContain("pin refused (401)");
  await secondOpen;
  expect(second.proofs.map(([action]) => action)).toEqual(["pin", "lease"]);
});

test("an open cancelled while it waits on another open's pin ends at once (#784 U7a)", async () => {
  const pins = new FirstPins();
  const held = heldPin();
  const first = fixture({ pins, reply: held.reply });
  void first.open(origin, { ticket, host }, first.prove, new AbortController().signal).catch(() => undefined);
  const second = fixture({ pins });
  const secondAbort = new AbortController();
  const secondOpen = second.open(origin, { ticket, host }, second.prove, secondAbort.signal).catch((error: unknown) => error);
  await Promise.resolve();
  secondAbort.abort();
  expect(((await secondOpen) as DOMException).name).toBe("AbortError");
  expect(second.seen).toEqual([]);
  held.answer(200);
});

test("the kept pin is found however the server address is written (#784 U7a)", async () => {
  const pins = new FirstPins();
  const first = fixture({ pins });
  await first.open(origin, { ticket, host }, first.prove, new AbortController().signal);
  const later = fixture({ pins });
  await later.open(`${origin}/`, { ticket, host }, later.prove, new AbortController().signal);
  expect(later.proofs.map(([action]) => action)).toEqual(["lease"]);
});
