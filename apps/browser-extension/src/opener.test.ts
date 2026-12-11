// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Tests for the extension's terminal opener (#784 U7a, #893): where the device key comes from (the roster check, never
 * the server), what it signs, when it refuses, and which reason a refusal carries. The mesh socket itself is a
 * stand-in here; the browser-peer package has its own tests, and the headed proof runs the real one.
 */
import { expect, test } from "bun:test";
import { MeshRefused, NodeIdentityRefusedError, refusalFrom, type NodePin } from "../../../packages/browser-peer/src/index";
import { createOpener, type OpenerDeps, type RosterKey } from "./opener";
import { OpenRefused, type MeshRefusalReason } from "./refusal";

/** The chosen server. */
const origin = "https://ssh.example.org";
/** The one-use terminal ticket the tab passed in. */
const ticket = "t".repeat(43);
/** The device the terminal runs on. */
const host = "0b7c2f3e-5a1d-4c8e-9f60-1d2e3f4a5b6c";
/** The same device id as 16 bytes. */
const hostBytes = Uint8Array.from(host.replaceAll("-", "").match(/../g)!.map((pair) => parseInt(pair, 16)));
/** A terminal session the tab asks to re-attach. */
const session = "6a5b4c3d-2e1f-4a0b-8c9d-0e1f2a3b4c5d";
/** The key the roster lists for the device: a stand-in for the 1,984-byte composite identity key ("K1"). */
const rosterIdentity = new Uint8Array(1_984).fill(7);
/** Where the packaged WASM lives inside the extension. */
const wasmUrl = "chrome-extension://abc/infraternal_browser_peer_bg.wasm";
/** The pin route the extension used to take a server-named key from. It must never be asked again. */
const PIN_ROUTE = "/v1/mesh/browser-extension/pin";

/** One recorded request: its URL and its options. */
interface Seen { url: string; init: RequestInit | undefined }

/** A roster check that vouches for `pin` (by default the device's own id and K1). */
const vouches = (pin: NodePin = { nodeHostId: hostBytes, nodeIdentity: rosterIdentity }): RosterKey => async () => pin;

/**
 * Build an opener with a recording fetch and a mesh-socket stand-in that drives the lease fetch the way the real one
 * does (the WASM first, then the lease), then reports what it was given. `lease` decides the lease answer, and
 * `socketFails` makes the socket throw after the lease.
 */
function fixture(over: { rosterKey?: RosterKey; lease?: () => Response; socketFails?: unknown } = {}) {
  const seen: Seen[] = [];
  const proofs: Array<[string, string]> = [];
  let options: Parameters<OpenerDeps["openSocket"]>[0] | undefined;
  const deps: OpenerDeps = {
    wasmUrl,
    ...(over.rosterKey ? { rosterKey: over.rosterKey } : {}),
    fetch: (async (input: RequestInfo | URL, init?: RequestInit) => {
      seen.push({ url: String(input), init });
      if (String(input).endsWith("/v1/mesh/browser-lease") && over.lease) return over.lease();
      return new Response("ok");
    }) as typeof fetch,
    openSocket: (async (given) => {
      options = given;
      await given!.fetchImpl!(wasmUrl);
      const lease = await given!.fetchImpl!(new URL("/v1/mesh/browser-lease", given!.serverOrigin).toString(), {
        method: "POST", credentials: given!.credentials ?? "same-origin", headers: { "content-type": "application/json" },
        body: JSON.stringify({ wg_public_key: "k", target_host_id: given!.targetHostId, session_id: given!.sessionId }),
      });
      // As the browser-peer package does: a refused lease is a typed refusal read by its one parser.
      if (!lease.ok) throw await refusalFrom(lease);
      if (over.socketFails !== undefined) throw over.socketFails;
      return { readyState: 1, onmessage: null, onclose: null, onerror: null, send() {}, close() {} } as never;
    }) as OpenerDeps["openSocket"],
  };
  const prove = async (action: "lease", body: string): Promise<string> => {
    proofs.push([action, body]);
    return `proof-${action}`;
  };
  return { open: createOpener(deps), seen, proofs, options: () => options, prove };
}

/** Read a header from a recorded request, whatever form its headers took. */
const header = (seen: Seen, name: string): string | null => new Headers(seen.init?.headers).get(name);

/** Run an open and return what it threw, or undefined. */
async function failure(run: ReturnType<typeof fixture>, open: { ticket: string; host: string; session?: string } = { ticket, host }): Promise<unknown> {
  return run.open(origin, open, run.prove, new AbortController().signal).then(() => undefined, (error: unknown) => error);
}

test("with no roster check (the real worker today), an open refuses unverified and asks the server for nothing (#893 S8)", async () => {
  const run = fixture();
  const error = await failure(run, { ticket, host, session });
  expect(error).toBeInstanceOf(OpenRefused);
  expect((error as OpenRefused).reason).toBe("unverified");
  expect(run.seen).toEqual([]);
  expect(run.proofs).toEqual([]);
  expect(run.options()).toBeUndefined();
});

test("the socket receives the roster's key K1, the pin route is never called, and the lease is signed over its exact body", async () => {
  const run = fixture({ rosterKey: vouches() });
  await run.open(origin, { ticket, host, session }, run.prove, new AbortController().signal);

  expect(run.seen.some(({ url }) => url.includes(PIN_ROUTE))).toBe(false);
  const [wasm, lease] = run.seen as [Seen, Seen];
  // The packaged WASM is fetched as it is: no ticket, no proof.
  expect(wasm.url).toBe(wasmUrl);
  expect(header(wasm, "authorization")).toBeNull();
  // The lease carries the ticket and a proof over exactly the bytes sent.
  expect(lease.url).toBe(`${origin}/v1/mesh/browser-lease`);
  expect(lease.init?.credentials).toBe("omit");
  expect(header(lease, "authorization")).toBe(`Infraternal-Extension ${ticket}`);
  expect(header(lease, "x-infraternal-proof")).toBe("proof-lease");
  expect(header(lease, "content-type")).toBe("application/json");
  expect(lease.init?.redirect).toBe("error");
  expect(run.proofs).toEqual([["lease", lease.init?.body as string]]);

  // The socket is opened against the chosen server with the roster's key, never with cookies.
  const options = run.options()!;
  expect(options.serverOrigin).toBe(origin);
  expect(options.wasmUrl).toBe(wasmUrl);
  expect(options.credentials).toBe("omit");
  expect(options.targetHostId).toBe(host);
  expect(options.sessionId).toBe(session);
  expect(options.nodeHostId).toEqual(hostBytes);
  expect(options.nodeIdentity).toEqual(rosterIdentity);
});

test("an unlisted device or a failed roster check refuses unverified before POST /v1/mesh/browser-lease (#893 S8)", async () => {
  const checks: RosterKey[] = [
    async () => { throw new Error("device is not in the roster"); },
    async () => { throw new Error("roster signature is tampered"); },
    // A key for another device, a short id, or a wrong-size key is no vouching at all.
    vouches({ nodeHostId: new Uint8Array(16).fill(1), nodeIdentity: rosterIdentity }),
    vouches({ nodeHostId: hostBytes.subarray(0, 8), nodeIdentity: rosterIdentity }),
    vouches({ nodeHostId: hostBytes, nodeIdentity: rosterIdentity.subarray(0, 32) }),
  ];
  for (const rosterKey of checks) {
    const run = fixture({ rosterKey });
    const error = await failure(run);
    expect((error as OpenRefused).reason).toBe("unverified");
    expect(run.seen).toEqual([]);
    expect(run.proofs).toEqual([]);
    expect(run.options()).toBeUndefined();
  }
});

test("a refused lease ends the open with the reason from its body, through the shared list (#893)", async () => {
  const cases: Array<[() => Response, MeshRefusalReason]> = [
    [() => Response.json({ reason: "session_gone" }, { status: 410 }), "session_gone"],
    [() => Response.json({ reason: "account_unconfirmed" }, { status: 403 }), "account_unconfirmed"],
    [() => Response.json({ reason: "permission" }, { status: 403 }), "permission"],
    [() => Response.json({ reason: "no_private_route" }, { status: 409 }), "no_private_route"],
    [() => Response.json({ reason: "host_memory_low" }, { status: 503 }), "host_memory_low"],
    [() => Response.json({ reason: "links_full" }, { status: 503 }), "unavailable"],
    [() => Response.json({ reason: "please use the server path" }, { status: 503 }), "unavailable"],
    [() => new Response("not json", { status: 502 }), "unavailable"],
    // Too long to read: no reason, so the status decides, as the browser-peer package reads it.
    [() => Response.json({ reason: "permission", pad: "x".repeat(8_192) }, { status: 403 }), "unavailable"],
    // An ended session with no readable reason is still session_gone, never a retry (#893 Neon r1 P2).
    [() => new Response("", { status: 410 }), "session_gone"],
    [() => Response.json({ reason: "session_gone", pad: "x".repeat(8_192) }, { status: 410 }), "session_gone"],
  ];
  for (const [lease, reason] of cases) {
    const run = fixture({ rosterKey: vouches(), lease });
    const error = await failure(run);
    expect(error).toBeInstanceOf(OpenRefused);
    expect((error as OpenRefused).reason).toBe(reason);
  }
});

test("a typed refusal from the socket wins over any other reading (#893 Neon r1 P2)", async () => {
  for (const reason of ["session_gone", "no_private_route", "permission"] as const) {
    const run = fixture({ rosterKey: vouches(), socketFails: new MeshRefused(reason) });
    expect(((await failure(run)) as OpenRefused).reason).toBe(reason);
  }
});

test("a node that can't prove the roster's key is unverified; any other socket failure is unavailable", async () => {
  const proof = fixture({ rosterKey: vouches(), socketFails: new NodeIdentityRefusedError() });
  expect(((await failure(proof)) as OpenRefused).reason).toBe("unverified");
  const relay = fixture({ rosterKey: vouches(), socketFails: new Error("relay dropped") });
  expect(((await failure(relay)) as OpenRefused).reason).toBe("unavailable");
});

test("the socket's fetch refuses any address but the WASM and the lease", async () => {
  const run = fixture();
  let leaked: unknown;
  const deps: OpenerDeps = {
    wasmUrl,
    rosterKey: vouches(),
    fetch: (async (input: RequestInfo | URL) => {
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
  const run = fixture({ rosterKey: vouches() });
  const abort = new AbortController();
  abort.abort();
  await expect(run.open(origin, { ticket, host }, run.prove, abort.signal)).rejects.toThrow();
  expect(run.seen).toEqual([]);
  expect(run.proofs).toEqual([]);
});

test("an abort while the roster check runs is a cancel, not a refusal, and signs no lease", async () => {
  const abort = new AbortController();
  const run = fixture({ rosterKey: async () => { abort.abort(); throw new DOMException("aborted", "AbortError"); } });
  const error = await run.open(origin, { ticket, host }, run.prove, abort.signal).catch((e: unknown) => e);
  expect(error).not.toBeInstanceOf(OpenRefused);
  expect(run.proofs).toEqual([]);
  expect(run.seen).toEqual([]);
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
      rosterKey: vouches(),
      fetch: (async () => {
        signedLease = true;
        return new Response("ok");
      }) as unknown as typeof fetch,
      openSocket: (async (given: { fetchImpl?: typeof fetch }) => attempt(given.fetchImpl!)) as never,
    };
    await expect(createOpener(deps)(origin, { ticket, host }, run.prove, new AbortController().signal)).rejects.toThrow();
    expect(signedLease).toBe(false);
  }
});

test("an opener called with a host or session that is not a lower-case UUID asks for nothing", async () => {
  for (const bad of [{ ticket, host: "zz".repeat(18) }, { ticket, host: host.toUpperCase() }, { ticket, host, session: "x" }]) {
    const run = fixture({ rosterKey: vouches() });
    await expect(run.open(origin, bad, run.prove, new AbortController().signal)).rejects.toThrow();
    expect(run.seen).toEqual([]);
    expect(run.proofs).toEqual([]);
  }
});
