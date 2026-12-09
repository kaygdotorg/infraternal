// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Tests for the extension's terminal opener (#784 U7a): what it asks the server for, what it signs, and when it refuses.
 * The mesh socket itself is a stand-in here; the browser-peer package has its own tests, and the headed proof runs the
 * real one.
 */
import { expect, test } from "bun:test";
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
function fixture(pin: { status?: number; hostId?: Uint8Array } = {}) {
  const seen: Seen[] = [];
  const proofs: Array<[string, string]> = [];
  let options: Parameters<OpenerDeps["openSocket"]>[0] | undefined;
  const deps: OpenerDeps = {
    wasmUrl,
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ url: String(input), init });
      if (String(input).endsWith("/v1/mesh/browser-extension/pin")) {
        return Response.json({ host_id: b64(pin.hostId ?? hostBytes), identity: b64(identity) }, { status: pin.status ?? 200 });
      }
      return new Response("ok");
    }) as typeof fetch,
    openSocket: (async (given) => {
      options = given;
      await given!.fetchImpl!(wasmUrl);
      await given!.fetchImpl!(new URL("/v1/mesh/browser-lease", origin).toString(), {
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
