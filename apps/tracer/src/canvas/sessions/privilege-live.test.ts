// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for the live privilege service (`privilege-live.on-demand.ts`, #824). They swap the network and the passkey
 * prompt for test ports, so the order of the server calls can be checked without a browser or a server.
 */
import { afterAll, afterEach, describe, expect, spyOn, test } from "bun:test";
import type { HostEntry } from "./adapter";
import { createLivePrivilege, type Answer, type LivePrivilegePorts } from "./privilege-live.on-demand";

/** The routed host's id. */
const HOST = "33333333-3333-4333-8333-333333333333";
/** The routed host: a rootless Linux machine this account manages. */
const host = { id: HOST, name: "build-07", mode: "rootless", platform: "linux", online: true } as unknown as HostEntry;

/** A `begin` answer for a passwordless host, so no seal key is needed. */
const ready = (attempt: string): Answer => ({
  status: 200,
  body: { attempt, method: "sudo-nopasswd", sealKey: null, approval: { ceremony: `c-${attempt}`, options: { publicKey: {} } } },
});

/** A gate the test opens by hand, to hold one server call pending. */
function gate(): { promise: Promise<void>; open(): void } {
  let open!: () => void;
  const promise = new Promise<void>((resolve) => { open = resolve; });
  return { promise, open };
}

/** Lets every already-settled continuation run. */
const settle = () => new Promise((resolve) => setTimeout(resolve, 0));

/** A service over recorded test ports; `cancelGate` holds every `cancel` until it is opened. */
function service(ports: Partial<LivePrivilegePorts> = {}, cancelGate?: Promise<void>) {
  const calls: string[] = [];
  let begun = 0;
  const live = createLivePrivilege({
    hosts: () => [host],
    onHostsChange: () => () => undefined,
    canManage: () => true,
    ports: {
      async post(path: string): Promise<Answer> {
        calls.push(path);
        if (path === "begin") return ready(`a${++begun}`);
        if (path === "cancel") { await cancelGate; calls.push("cancel-done"); return { status: 204, body: {} }; }
        if (path === "finish") return { status: 200, body: { outcome: "started" } };
        if (path === "status") return { status: 200, body: { step: "done" } };
        return { status: 200, body: {} };
      },
      passkey: async () => ({}),
      proof: () => ({ id: "proof" }),
      pollMs: 1,
      ...ports,
    },
  });
  return { live, calls };
}

describe("a stale prepared attempt", () => {
  let now = 1_000_000;
  const clock = spyOn(Date, "now").mockImplementation(() => now);
  afterEach(() => { now = 1_000_000; });
  afterAll(() => { clock.mockRestore(); });

  test("prepare opens the new attempt only after the server let go of the old one", async () => {
    const held = gate();
    const { live, calls } = service({}, held.promise);
    await live.prepare!(HOST);
    expect(calls).toEqual(["begin"]);
    now += 91_000;
    const second = live.prepare!(HOST);
    await settle();
    expect(calls).toEqual(["begin", "cancel"]);
    held.open();
    await second;
    expect(calls).toEqual(["begin", "cancel", "cancel-done", "begin"]);
  });

  test("attempt opens the new attempt only after the server let go of the old one", async () => {
    const held = gate();
    const { live, calls } = service({}, held.promise);
    await live.prepare!(HOST);
    now += 91_000;
    const outcome = live.attempt(HOST, "sudo", "");
    await settle();
    expect(calls).toEqual(["begin", "cancel"]);
    held.open();
    expect(await outcome).toEqual({ ok: true });
    expect(calls.slice(0, 4)).toEqual(["begin", "cancel", "cancel-done", "begin"]);
  });
});

describe("following a started upgrade", () => {
  test("stops asking once the pane closed", async () => {
    const stop = new AbortController();
    let polls = 0;
    const { live } = service({
      pollMs: 5,
      async post(path: string): Promise<Answer> {
        if (path === "begin") return ready("a1");
        if (path === "finish") return { status: 200, body: { outcome: "started" } };
        // A service that kept asking would see the upgrade end at the tenth ask, so a failing case ends too.
        if (path === "status") { if (++polls === 2) stop.abort(); return { status: 200, body: { step: polls < 10 ? "installing" : "done" } }; }
        return { status: 204, body: {} };
      },
    });
    const outcome = await live.attempt(HOST, "sudo", "", undefined, stop.signal);
    expect(outcome).toEqual({ ok: false, reason: "timeout" });
    const seen = polls;
    await new Promise((resolve) => setTimeout(resolve, 40));
    expect(seen).toBe(2);
    expect(polls).toBe(2);
  });

  for (const status of [401, 403]) {
    test(`stops at once when the server answers ${status}`, async () => {
      let polls = 0;
      const { live } = service({
        async post(path: string): Promise<Answer> {
          if (path === "begin") return ready("a1");
          if (path === "finish") return { status: 200, body: { outcome: "started" } };
          if (path === "status") { polls++; return { status, body: {} }; }
          return { status: 204, body: {} };
        },
      });
      const outcome = await live.attempt(HOST, "sudo", "");
      expect(outcome.ok).toBe(false);
      expect(outcome.ok === false && outcome.reason).toBe("refused");
      expect(polls).toBe(1);
    });
  }
});

describe("a password that can't be sealed", () => {
  /** A `begin` answer for a sudo host whose seal key is `sealKey`. */
  const sudoReady = (sealKey: string): Answer => ({
    status: 200,
    body: { attempt: "44444444-4444-4444-8444-444444444444", method: "sudo", sealKey, approval: { ceremony: "c", options: { publicKey: {} } } },
  });
  /** A valid-looking X25519 public key: the curve's base point. */
  const basePoint = btoa(String.fromCharCode(9, ...new Array(31).fill(0)));

  /** The sentence a try ends with when `begin` hands out `sealKey` and the person typed `secret`. */
  const sentence = async (sealKey: string, secret: string): Promise<string> => {
    const { live } = service({
      async post(path: string): Promise<Answer> {
        if (path === "begin") return sudoReady(sealKey);
        return { status: 204, body: {} };
      },
    });
    const outcome = await live.attempt(HOST, "sudo", secret);
    return outcome.ok === false && outcome.reason === "refused" ? outcome.message : JSON.stringify(outcome);
  };

  test("too long says so, not that the browser lacks X25519", async () => {
    expect(await sentence(basePoint, "x".repeat(1025))).toBe("That password is longer than the device takes (1,024 bytes at most). Nothing was sent.");
  });
  test("a malformed seal key is the server's answer not fitting", async () => {
    expect(await sentence("!!not base64!!", "hunter2")).toBe("The server's answer for build-07 didn't fit. Nothing was sent.");
    expect(await sentence(btoa("short"), "hunter2")).toBe("The server's answer for build-07 didn't fit. Nothing was sent.");
  });
});

describe("a try whose pane closed before it finished", () => {
  /** A service that records its calls and passkey prompts, with `begin` and the passkey held until opened. */
  function held() {
    const calls: string[] = [];
    let prompts = 0;
    const beginGate = gate();
    const passkeyGate = gate();
    const { live } = service({
      async post(path: string): Promise<Answer> {
        calls.push(path);
        if (path === "begin") { await beginGate.promise; return ready("a1"); }
        if (path === "finish") return { status: 200, body: { outcome: "started" } };
        if (path === "status") return { status: 200, body: { step: "done" } };
        return { status: 204, body: {} };
      },
      passkey: async () => { prompts++; await passkeyGate.promise; return {}; },
    });
    return { live, calls, prompts: () => prompts, beginGate, passkeyGate };
  }

  test("closed while the attempt opened: no passkey prompt, the attempt goes back", async () => {
    const t = held();
    const stop = new AbortController();
    const outcome = t.live.attempt(HOST, "sudo", "", undefined, stop.signal);
    await settle();
    stop.abort();
    t.beginGate.open();
    expect(await outcome).toEqual({ ok: false, reason: "timeout" });
    expect(t.prompts()).toBe(0);
    expect(t.calls).toEqual(["begin", "cancel"]);
  });

  test("closed while the passkey prompt was up: no finish, the attempt goes back", async () => {
    const t = held();
    t.beginGate.open();
    const stop = new AbortController();
    const outcome = t.live.attempt(HOST, "sudo", "", undefined, stop.signal);
    await settle();
    expect(t.prompts()).toBe(1);
    stop.abort();
    t.passkeyGate.open();
    expect(await outcome).toEqual({ ok: false, reason: "timeout" });
    expect(t.calls).toEqual(["begin", "cancel"]);
  });

  test("closed before the tap reached the service: nothing is asked, the prepared attempt goes back", async () => {
    const t = held();
    t.beginGate.open();
    await t.live.prepare!(HOST);
    const stop = new AbortController();
    stop.abort();
    expect(await t.live.attempt(HOST, "sudo", "", undefined, stop.signal)).toEqual({ ok: false, reason: "timeout" });
    await settle();
    expect(t.prompts()).toBe(0);
    expect(t.calls).toEqual(["begin", "cancel"]);
  });
});

describe("an attempt given back", () => {
  test("by release(): the next begin waits for the server to let go of it", async () => {
    const held = gate();
    const { live, calls } = service({}, held.promise);
    await live.prepare!(HOST);
    live.release!(HOST);
    const outcome = live.attempt(HOST, "sudo", "");
    await settle();
    expect(calls).toEqual(["begin", "cancel"]);
    held.open();
    expect(await outcome).toEqual({ ok: true });
    expect(calls.slice(0, 4)).toEqual(["begin", "cancel", "cancel-done", "begin"]);
  });

  test("by release() while it was still opening: the next begin waits for it to open and go back", async () => {
    const beginGate = gate();
    const calls: string[] = [];
    let begun = 0;
    const { live } = service({
      async post(path: string): Promise<Answer> {
        calls.push(path);
        if (path === "begin") { if (++begun === 1) await beginGate.promise; return ready(`a${begun}`); }
        if (path === "finish") return { status: 200, body: { outcome: "started" } };
        if (path === "status") return { status: 200, body: { step: "done" } };
        return { status: 204, body: {} };
      },
    });
    void live.prepare!(HOST);
    await settle();
    live.release!(HOST);
    const second = live.prepare!(HOST);
    await settle();
    expect(calls).toEqual(["begin"]);
    beginGate.open();
    await second;
    expect(calls).toEqual(["begin", "cancel", "begin"]);
  });

  test("after a dismissed passkey: the try ends only once the server let go of it", async () => {
    const held = gate();
    const { live, calls } = service({ proof: () => undefined }, held.promise);
    let done = false;
    const outcome = live.attempt(HOST, "sudo", "").then((value) => { done = true; return value; });
    await settle();
    expect(calls).toEqual(["begin", "cancel"]);
    expect(done).toBe(false);
    held.open();
    expect((await outcome).ok).toBe(false);
    expect(calls).toEqual(["begin", "cancel", "cancel-done"]);
  });
});

describe("the wait for an attempt being given back", () => {
  /** The second host, for checking that one host's wait never holds another's. */
  const OTHER = "55555555-5555-4555-8555-555555555555";

  /** A service whose `cancel` never answers, or rejects when `rejects` is set; it records each call with its host. */
  function stuck(rejects = false, cancelWaitMs = 30) {
    const calls: string[] = [];
    let begun = 0;
    const { live } = service({
      cancelWaitMs,
      async post(path: string, body: unknown): Promise<Answer> {
        const host = (body as { host?: string }).host;
        calls.push(host ? `${path}:${host === OTHER ? "B" : "A"}` : path);
        if (path === "begin") return ready(`a${++begun}`);
        if (path === "cancel") return rejects ? Promise.reject(new Error("link dropped")) : new Promise<Answer>(() => undefined);
        if (path === "finish") return { status: 200, body: { outcome: "started" } };
        if (path === "status") return { status: 200, body: { step: "done" } };
        return { status: 204, body: {} };
      },
    });
    return { live, calls };
  }

  test("a cancel that never answers stops holding begin once the bound has passed", async () => {
    const { live, calls } = stuck();
    await live.prepare!(HOST);
    live.release!(HOST);
    const next = live.prepare!(HOST);
    await settle();
    expect(calls).toEqual(["begin:A", "cancel"]);
    await next;
    expect(calls).toEqual(["begin:A", "cancel", "begin:A"]);
  });

  test("a try's own cancel that never answers doesn't hold the try for ever", async () => {
    const { live } = service({ cancelWaitMs: 30, proof: () => undefined, async post(path: string): Promise<Answer> {
      if (path === "begin") return ready("a1");
      if (path === "cancel") return new Promise<Answer>(() => undefined);
      return { status: 204, body: {} };
    } });
    expect((await live.attempt(HOST, "sudo", "")).ok).toBe(false);
  });

  test("a pending cancel on one host never holds begin on another", async () => {
    const { live, calls } = stuck();
    await live.prepare!(HOST);
    live.release!(HOST);
    await live.prepare!(OTHER);
    expect(calls).toEqual(["begin:A", "cancel", "begin:B"]);
  });

  test("a cancel that fails doesn't keep the host's slot", async () => {
    // The bound is far beyond the test's own limit, so only the failure itself can free the slot in time.
    const { live, calls } = stuck(true, 60_000);
    await live.prepare!(HOST);
    live.release!(HOST);
    await settle();
    // Well before the bound: the failed cancel freed the slot at once.
    await live.prepare!(HOST);
    expect(calls).toEqual(["begin:A", "cancel", "begin:A"]);
  });
});
