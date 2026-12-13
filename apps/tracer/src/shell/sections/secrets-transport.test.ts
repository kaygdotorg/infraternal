// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The Secrets transport over the owner actions (#830, D495), run against the hosts double with the contract's exact shapes
 * (`apps/tracer/test/secrets-host-double.ts`): chunked reads and writes, the chained upload with its one proof on chunk 0
 * (D434), a create's key and wrap and smaller chunks, a stale write, paging the list, and replies that break a rule.
 *
 * Since #830 S2 a host refuses the create this transport sends (a key on chunk 0, no signed statement before it). The
 * tests of that path ask the double for `unsignedCreates` (see {@link UNSIGNED}); one test shows the default double, like a
 * host, refusing it.
 */
import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { createHostsDouble, fakeSignUpload, fakeWriteKey, keyShortForm, type HostsDouble } from "../../../test/secrets-host-double";
import type { UploadPlan } from "./secrets-module";
import {
  CREATE_CHUNK_BYTES, CREATE_FIRST_CHUNK_BYTES, MAX_SERIALIZED_ENVELOPE_BYTES, MAX_VAULT_CHUNK_BYTES, MAX_WRAP_BYTES, VAULT_OWNER_GET_CHUNK_ACTION,
  VAULT_OWNER_PUT_CHUNK_ACTION, WRITE_FIRST_CHUNK_BYTES,
} from "./secrets-owner-actions";
import { RolledBack, StaleGeneration, createConnectionTransport, uploadChunkSizes, type CallAction } from "./secrets-transport";

/**
 * The double for a test of the tab's create path, which no host takes since #830 S2: it stays tested until the tab signs
 * creates (S3, S4) and replaces it.
 */
const UNSIGNED = { unsignedCreates: true } as const;

/** The vault every chunk test reads or writes. */
const VAULT = "vault_" + "a".repeat(32);
/** The stand-in write key, as long as a real composite key. */
const KEY = fakeWriteKey("transport");

/**
 * A sealed-file-shaped JSON text of about `size` bytes at `generation`. Its ciphertext is canonical base64url and its
 * `ciphertext_sha256` the digest of the decoded bytes, as the host checks.
 */
const sealed = (generation: number, size: number, vaultId = VAULT, requestId = `req-${generation}`): string => {
  const base = { version: 1, vault_id: vaultId, generation, account_key_binding: "b".repeat(64), nonce: "n", ciphertext_sha256: "", request_id: requestId, ciphertext: "" };
  const ciphertext = Buffer.alloc(Math.max(1, Math.floor((size - JSON.stringify(base).length) * 3 / 4)), 7).toString("base64url");
  return JSON.stringify({ ...base, ciphertext, ciphertext_sha256: createHash("sha256").update(Buffer.from(ciphertext, "base64url")).digest("hex") });
};

/** One double host holding the vault at `generation`. */
function hostWith(generation: number, size: number): HostsDouble {
  const double = createHostsDouble(["host-a"]);
  double.hosts.get("host-a")!.vaults.set(VAULT, { envelope: sealed(generation, size), writePublicKey: KEY, wrap: "{}" });
  return double;
}

/** The signed upload the double accepts for replacing `expected` with `envelope` (a create passes its `wrap`). */
const planFor = (expected: number, envelope: string, wrap: string | null = null): UploadPlan =>
  fakeSignUpload(KEY, VAULT, expected, envelope, wrap, ...uploadChunkSizes(expected === 0));
/** A wrap-shaped JSON text padded to `size` bytes. */
const wrapOf = (size: number): string => JSON.stringify({ version: 1, vault_id: VAULT, account_key_binding: "b".repeat(64), salt: "s".repeat(43), nonce: "n".repeat(16), ciphertext: "c".repeat(64) }).padEnd(size, " ");

test("a file of several chunks reads back whole, every call shaped as the contract says", async () => {
  const double = hostWith(3, MAX_VAULT_CHUNK_BYTES * 2 + 100);
  const got = await createConnectionTransport(double.call).get("host-a", VAULT, 0);
  expect(got).toEqual({ envelope: sealed(3, MAX_VAULT_CHUNK_BYTES * 2 + 100), generation: 3 });
  expect(double.calls.map(({ input }) => input)).toEqual([0, 1, 2].map((index) => ({ vault_id: VAULT, offset: index * MAX_VAULT_CHUNK_BYTES, max_bytes: MAX_VAULT_CHUNK_BYTES })));
});

test("a read that sees the vault move on between chunks starts over", async () => {
  const double = hostWith(3, MAX_VAULT_CHUNK_BYTES + 10);
  double.before = (action) => {
    if (action === VAULT_OWNER_GET_CHUNK_ACTION && double.calls.length === 2) double.hosts.get("host-a")!.vaults.set(VAULT, { envelope: sealed(4, MAX_VAULT_CHUNK_BYTES + 10), writePublicKey: KEY, wrap: "{}" });
  };
  const got = await createConnectionTransport(double.call).get("host-a", VAULT, 0);
  expect(got.generation).toBe(4);
  expect(double.calls.map(({ input }) => input.offset)).toEqual([0, MAX_VAULT_CHUNK_BYTES, 0, MAX_VAULT_CHUNK_BYTES]);
});

test("a reply for another vault, at another offset or past the end is refused", async () => {
  const bad: CallAction[] = [
    async () => ({ vault_id: "vault_" + "b".repeat(32), generation: 1, total_bytes: 2, offset: 0, data_b64: "e30", done: true }),
    async () => ({ vault_id: VAULT, generation: 1, total_bytes: 2, offset: 5, data_b64: "e30", done: true }),
    async () => ({ vault_id: VAULT, generation: 1, total_bytes: 1, offset: 0, data_b64: "e30", done: true }),
    async () => ({ vault_id: VAULT, generation: 1, total_bytes: 9, offset: 0, data_b64: "e30", done: true }),
  ];
  for (const call of bad) await expect(createConnectionTransport(call).get("h", VAULT, 0)).rejects.toThrow();
});

test("a write goes in order, the proof and its digest on chunk 0 only, a link on every chunk, and no key or wrap", async () => {
  const double = hostWith(1, 10);
  const next = sealed(2, MAX_VAULT_CHUNK_BYTES + WRITE_FIRST_CHUNK_BYTES + 1);
  await createConnectionTransport(double.call).put("host-a", VAULT, 1, next, planFor(1, next));
  const puts = double.calls.filter(({ action }) => action === VAULT_OWNER_PUT_CHUNK_ACTION).map(({ input }) => input);
  expect(puts.map((input) => [input.offset, input.total_bytes, input.expected_generation, input.request_id, "write_proof" in input, "ciphertext_sha256" in input, "next_link" in input, "write_public_key" in input, "wrap" in input])).toEqual([
    [0, Buffer.byteLength(next), 1, "req-2", true, true, true, false, false],
    [WRITE_FIRST_CHUNK_BYTES, Buffer.byteLength(next), 1, "req-2", false, false, true, false, false],
    [WRITE_FIRST_CHUNK_BYTES + MAX_VAULT_CHUNK_BYTES, Buffer.byteLength(next), 1, "req-2", false, false, true, false, false],
  ]);
  expect(double.hosts.get("host-a")!.vaults.get(VAULT)!.envelope).toBe(next);
});

test("a host refuses the create the tab sends today, a key on chunk 0 with no signed statement, and keeps nothing (#830 S2)", async () => {
  const double = createHostsDouble(["host-a"]);
  const first = sealed(1, 600);
  const wrap = "{\"wrap\":1}";
  await expect(createConnectionTransport(double.call).put("host-a", VAULT, 0, first, planFor(0, first, wrap), wrap)).rejects.toThrow();
  // Refused at chunk 0, before anything is staged; nothing is stored.
  expect(double.calls.map(({ input }) => input.offset)).toEqual([0]);
  expect(double.hosts.get("host-a")!.vaults.size).toBe(0);
  // Without the key (a keyless chunk 0 at generation 0) it is a create no statement admitted: refused all the same.
  const seeding = createHostsDouble(["host-a"], UNSIGNED);
  await createConnectionTransport(seeding.call).put("host-a", VAULT, 0, first, planFor(0, first, wrap), wrap);
  const keyless = { ...seeding.calls[0]!.input };
  delete keyless.write_public_key;
  await expect(double.call(VAULT_OWNER_PUT_CHUNK_ACTION, { host_id: "host-a", input: keyless })).rejects.toThrow();
  expect(double.hosts.get("host-a")!.vaults.size).toBe(0);
});

test("a create sends its key on a small chunk 0 and its wrap on the last, every call within 8 KiB", async () => {
  const double = createHostsDouble(["host-a"], UNSIGNED);
  // The longest request id and the largest wrap: the fullest calls a create can make.
  const first = sealed(1, CREATE_CHUNK_BYTES * 2 + 5, VAULT, "r".repeat(64));
  const wrap = wrapOf(MAX_WRAP_BYTES);
  await createConnectionTransport(double.call).put("host-a", VAULT, 0, first, planFor(0, first, wrap), wrap);
  const puts = double.calls.map(({ input }) => input);
  expect(puts.map((input) => [input.offset, input.write_public_key === KEY, "write_proof" in input, input.wrap === wrap])).toEqual([
    [0, true, true, false], [CREATE_FIRST_CHUNK_BYTES, false, false, false], [CREATE_FIRST_CHUNK_BYTES + CREATE_CHUNK_BYTES, false, false, true],
  ]);
  // The double refuses any call over 8 KiB, so the create above passing shows each fit; this shows how close chunk 0 runs.
  for (const input of puts) expect(Buffer.byteLength(JSON.stringify(input))).toBeLessThanOrEqual(8192);
  expect(double.hosts.get("host-a")!.vaults.get(VAULT)).toEqual({ envelope: first, writePublicKey: KEY, wrap });
});

test("a create's wrap swapped on the way does not end the chain, and nothing is stored", async () => {
  const double = createHostsDouble(["host-a"], UNSIGNED);
  const first = sealed(1, 600);
  await expect(createConnectionTransport(double.call).put("host-a", VAULT, 0, first, planFor(0, first, "{\"a\":1}"), "{\"a\":2}")).rejects.toThrow();
  expect(double.hosts.get("host-a")!.vaults.size).toBe(0);
});

test("a chunk changed, cut short or replaced by another write's on the way is refused, and nothing is stored", async () => {
  const next = sealed(2, MAX_VAULT_CHUNK_BYTES * 2 + 100);
  // Another write of the same length, vault, generation and request, whose ciphertext differs in every chunk.
  const parsed = JSON.parse(next) as { ciphertext: string; ciphertext_sha256: string };
  const filler = Buffer.alloc(Buffer.from(parsed.ciphertext, "base64url").byteLength, 9);
  const other = JSON.stringify({ ...parsed, ciphertext: filler.toString("base64url"), ciphertext_sha256: createHash("sha256").update(filler).digest("hex") });
  const otherPlan = planFor(1, other);
  const changes: ((input: Record<string, unknown>) => Record<string, unknown>)[] = [
    // One byte of chunk 1 changed.
    (input) => (input.offset === WRITE_FIRST_CHUNK_BYTES ? { ...input, data_b64: Buffer.from(Buffer.from(String(input.data_b64), "base64url").map((byte, i) => (i === 9 ? byte ^ 1 : byte))).toString("base64url") } : input),
    // Chunk 1 with another link.
    (input) => (input.offset === WRITE_FIRST_CHUNK_BYTES ? { ...input, next_link: "A".repeat(43) } : input),
    // Chunk 1 of another write of the same vault, generation and request.
    (input) => (input.offset === WRITE_FIRST_CHUNK_BYTES ? { ...input, data_b64: Buffer.from(other).subarray(WRITE_FIRST_CHUNK_BYTES, WRITE_FIRST_CHUNK_BYTES + MAX_VAULT_CHUNK_BYTES).toString("base64url"), next_link: otherPlan.chunks[1]!.next_link } : input),
    // A proof sent again on a later chunk.
    (input) => (input.offset === WRITE_FIRST_CHUNK_BYTES ? { ...input, write_proof: planFor(1, next).write_proof } : input),
  ];
  for (const change of changes) {
    const double = hostWith(1, 10);
    const call: CallAction = async (id, routed) => double.call(id, { ...routed, input: change(routed.input as Record<string, unknown>) });
    await expect(createConnectionTransport(call).put("host-a", VAULT, 1, next, planFor(1, next))).rejects.toThrow();
    expect(JSON.parse(double.hosts.get("host-a")!.vaults.get(VAULT)!.envelope).generation).toBe(1);
  }
});

test("a signed upload for another write, or one whose chunks do not fit the calls, is refused before anything is sent", async () => {
  const next = sealed(2, MAX_VAULT_CHUNK_BYTES + 100);
  const good = planFor(1, next);
  const bad: [string, UploadPlan, number, string | undefined][] = [
    ["another generation", good, 2, undefined],
    ["another request", { ...good, request_id: "req-x" }, 1, undefined],
    ["a gap", { ...good, chunks: [good.chunks[0]!, { ...good.chunks[1]!, offset: good.chunks[1]!.offset + 1, len: good.chunks[1]!.len - 1 }] }, 1, undefined],
    ["a chunk 0 too big for its call", fakeSignUpload(KEY, VAULT, 1, next, null, MAX_VAULT_CHUNK_BYTES, MAX_VAULT_CHUNK_BYTES), 1, undefined],
    ["a short proof", { ...good, write_proof: "A".repeat(86) }, 1, undefined],
    ["a key on a later write", { ...good, write_public_key: KEY }, 1, undefined],
    ["a wrap on a later write", good, 1, "{}"],
  ];
  for (const [what, plan, expected, wrap] of bad) {
    const double = hostWith(1, 10);
    await expect(createConnectionTransport(double.call).put("host-a", VAULT, expected, next, plan, wrap), what).rejects.toThrow();
    expect(double.calls.length, what).toBe(0);
  }
});

test("a write the host refuses as stale says so and stores nothing", async () => {
  const double = hostWith(4, 10);
  // This device's own generation 4, not the one stored: the same file again would be a retry, not a stale write.
  const next = sealed(4, 20, VAULT, "req-this-device");
  await expect(createConnectionTransport(double.call).put("host-a", VAULT, 3, next, planFor(3, next))).rejects.toBeInstanceOf(StaleGeneration);
  expect(double.hosts.get("host-a")!.vaults.get(VAULT)!.envelope).toBe(sealed(4, 10));
});

test("the list pages by the host's cursor and keeps the contract's fields", async () => {
  const double = createHostsDouble(["host-a"]);
  const ids = Array.from({ length: 40 }, (_, index) => `vault_${index.toString(16).padStart(32, "0")}`);
  for (const id of ids) double.hosts.get("host-a")!.vaults.set(id, { envelope: sealed(1, 50, id), writePublicKey: KEY, wrap: "w".repeat(300) });
  const transport = createConnectionTransport(double.call);
  const pages = [await transport.list("host-a")];
  while (pages.at(-1)!.next) {
    expect(pages.at(-1)!.next).toBe(pages.at(-1)!.vaults.at(-1)!.vault_id);
    pages.push(await transport.list("host-a", pages.at(-1)!.next!));
  }
  expect(pages.length).toBeGreaterThan(1);
  expect(pages.flatMap((page) => page.vaults.map((entry) => entry.vault_id))).toEqual(ids);
  expect(Object.keys(pages[0]!.vaults[0]!)).toEqual(["vault_id", "generation", "size", "write_key_sha256", "wrap"]);
  expect(pages[0]!.vaults[0]!.write_key_sha256).toBe(keyShortForm(KEY));
});

test("a list out of order, with a cursor that is not its last vault, or an id the host cannot make is refused", async () => {
  const entry = (id: string) => ({ vault_id: id, generation: 1, size: 1, write_key_sha256: null, wrap: null });
  const a = `vault_${"1".repeat(32)}`, b = `vault_${"2".repeat(32)}`;
  for (const reply of [{ vaults: [entry(b), entry(a)], next: null }, { vaults: [entry(a)], next: b }, { vaults: [entry("vault_X")], next: null }]) {
    await expect(createConnectionTransport(async () => reply).list("h")).rejects.toThrow();
  }
});

test("the role status asks with an empty input and reads role_enabled", async () => {
  const double = createHostsDouble(["host-a", "host-b"], { notStoring: ["host-a"] });
  const transport = createConnectionTransport(double.call);
  expect([await transport.roleEnabled("host-a"), await transport.roleEnabled("host-b")]).toEqual([false, true]);
  expect(double.calls.map(({ input }) => input)).toEqual([{}, {}]);
});

/** A call to `double` whose replies to `action` pass through `change` first: a host or relay that answers falsely. */
const tampered = (double: HostsDouble, action: string, change: (reply: Record<string, unknown>, input: Record<string, unknown>) => Record<string, unknown>): CallAction =>
  async (id, routed) => { const reply = await double.call(id, routed); return id === action ? change(reply, routed.input as Record<string, unknown>) : reply; };

describe("every reply is checked before it is used (#830, P2-2)", () => {
  test("a chunk's text longer than a chunk can be is refused before it is decoded", async () => {
    const decode = globalThis.atob;
    let decoded = 0;
    globalThis.atob = (text: string) => { decoded += 1; return decode(text); };
    try {
      const call: CallAction = async () => ({ vault_id: VAULT, generation: 1, total_bytes: 100, offset: 0, data_b64: "A".repeat(64 * 1024), done: false });
      await expect(createConnectionTransport(call).get("h", VAULT, 0)).rejects.toThrow();
      expect(decoded).toBe(0);
    } finally { globalThis.atob = decode; }
  });

  test("a chunk in non-canonical base64url is refused", async () => {
    // "e31" decodes to the same two bytes as "e30" with stray bits set: a host may not send it.
    const call: CallAction = async () => ({ vault_id: VAULT, generation: 1, total_bytes: 2, offset: 0, data_b64: "e31", done: true });
    await expect(createConnectionTransport(call).get("h", VAULT, 0)).rejects.toThrow();
  });

  test("a first chunk that says the file is empty, or larger than a vault may be, is refused at once", async () => {
    for (const total of [0, MAX_SERIALIZED_ENVELOPE_BYTES + 1]) {
      let calls = 0;
      const call: CallAction = async (_, routed) => { calls += 1; const offset = (routed.input as { offset: number }).offset; return { vault_id: VAULT, generation: 1, total_bytes: total, offset, data_b64: total ? "A".repeat(5460) + "AA" : "", done: total === 0 }; };
      await expect(createConnectionTransport(call).get("h", VAULT, 0)).rejects.toThrow();
      expect(calls).toBe(1);
    }
  });

  test("a reply whose done flag does not match its size is refused", async () => {
    const call: CallAction = async () => ({ vault_id: VAULT, generation: 1, total_bytes: 2, offset: 0, data_b64: "e30", done: false });
    await expect(createConnectionTransport(call).get("h", VAULT, 0)).rejects.toThrow();
  });

  test("a file older than this device has seen is refused at its first chunk, without reading on", async () => {
    const double = hostWith(3, MAX_VAULT_CHUNK_BYTES * 2 + 100);
    await expect(createConnectionTransport(double.call).get("host-a", VAULT, 5)).rejects.toBeInstanceOf(RolledBack);
    expect(double.calls.length).toBe(1);
  });

  test("a file that goes back a generation between chunks is refused, not read again", async () => {
    const double = hostWith(4, MAX_VAULT_CHUNK_BYTES + 10);
    double.before = (action) => {
      if (action === VAULT_OWNER_GET_CHUNK_ACTION && double.calls.length === 2) double.hosts.get("host-a")!.vaults.set(VAULT, { envelope: sealed(3, MAX_VAULT_CHUNK_BYTES + 10), writePublicKey: KEY, wrap: "{}" });
    };
    await expect(createConnectionTransport(double.call).get("host-a", VAULT, 0)).rejects.toBeInstanceOf(RolledBack);
    expect(double.calls.length).toBe(2);
  });

  test("a write reply for another vault, another byte count, an early commit or a wrong receipt is refused", async () => {
    const other = "vault_" + "b".repeat(32);
    const changes: ((reply: Record<string, unknown>) => Record<string, unknown>)[] = [
      (reply) => ({ ...reply, vault_id: other }),
      (reply) => ({ ...reply, received_bytes: Number(reply.received_bytes) - 1 }),
      (reply) => ({ ...reply, committed: true }),
      (reply) => (reply.committed ? { ...reply, receipt: { ...(reply.receipt as object), generation: 7 } } : reply),
      (reply) => (reply.committed ? { ...reply, receipt: { ...(reply.receipt as object), vault_id: other } } : reply),
    ];
    for (const change of changes) {
      const double = hostWith(1, 10);
      const next = sealed(2, MAX_VAULT_CHUNK_BYTES + 1);
      await expect(createConnectionTransport(tampered(double, VAULT_OWNER_PUT_CHUNK_ACTION, change)).put("host-a", VAULT, 1, next, planFor(1, next))).rejects.toThrow();
    }
  });

  test("a sealed file larger than a host keeps is refused before anything is sent", async () => {
    const double = hostWith(1, 10);
    const next = sealed(2, MAX_SERIALIZED_ENVELOPE_BYTES + 1);
    await expect(createConnectionTransport(double.call).put("host-a", VAULT, 1, next, planFor(1, next))).rejects.toThrow();
    expect(double.calls.length).toBe(0);
  });
});

describe("a write's receipt and a refused write's head are checked (#830, re-review P2-3)", () => {
  test("a receipt for other bytes, or whose flags are not booleans, is refused", async () => {
    const changes: ((receipt: Record<string, unknown>) => Record<string, unknown>)[] = [
      (receipt) => ({ ...receipt, ciphertext_sha256: "0".repeat(64) }),
      (receipt) => ({ ...receipt, idempotent_retry: "no" }),
      (receipt) => ({ ...receipt, durable: 1 }),
      (receipt) => { const { durable: _, ...rest } = receipt; return rest; },
    ];
    for (const change of changes) {
      const double = hostWith(1, 10);
      const next = sealed(2, 100);
      const call = tampered(double, VAULT_OWNER_PUT_CHUNK_ACTION, (reply) => (reply.committed ? { ...reply, receipt: change(reply.receipt as Record<string, unknown>) } : reply));
      await expect(createConnectionTransport(call).put("host-a", VAULT, 1, next, planFor(1, next))).rejects.toThrow();
    }
  });

  test("a refused write whose head is below the generation it replaced is a rollback, not another device's change", async () => {
    const double = hostWith(2, 10);
    const next = sealed(5, 20);
    await expect(createConnectionTransport(double.call).put("host-a", VAULT, 4, next, planFor(4, next))).rejects.toBeInstanceOf(RolledBack);
  });
});

describe("a listed or read vault is a stored one, and a wrap is measured in bytes (#830, re-review P3-6)", () => {
  /** A list reply of one entry with `change` applied. */
  const listing = (change: Record<string, unknown>): CallAction => async () =>
    ({ vaults: [{ vault_id: VAULT, generation: 1, size: 100, write_key_sha256: null, wrap: null, ...change }], next: null });

  test("a list entry at generation 0, of size 0, or larger than a vault may be is refused", async () => {
    for (const change of [{ generation: 0 }, { size: 0 }, { size: MAX_SERIALIZED_ENVELOPE_BYTES + 1 }]) {
      await expect(createConnectionTransport(listing(change)).list("h")).rejects.toThrow();
    }
    expect((await createConnectionTransport(listing({ size: MAX_SERIALIZED_ENVELOPE_BYTES })).list("h")).vaults.length).toBe(1);
  });

  test("a chunk at generation 0 is refused at once, without reading on", async () => {
    let calls = 0;
    const call: CallAction = async () => { calls += 1; return { vault_id: VAULT, generation: 0, total_bytes: 2, offset: 0, data_b64: "e30", done: true }; };
    await expect(createConnectionTransport(call).get("h", VAULT, 0)).rejects.toThrow();
    expect(calls).toBe(1);
  });

  test("a wrap within the limit in UTF-16 units but over it in UTF-8 bytes is refused", async () => {
    // Each "é" is one UTF-16 unit and two UTF-8 bytes: 1500 of them pass a .length check at MAX_WRAP_BYTES and are 3000 bytes.
    expect(1500).toBeLessThan(MAX_WRAP_BYTES);
    await expect(createConnectionTransport(listing({ wrap: "é".repeat(1500) })).list("h")).rejects.toThrow();
    expect((await createConnectionTransport(listing({ wrap: "é".repeat(MAX_WRAP_BYTES / 2) })).list("h")).vaults[0]!.wrap).toBe("é".repeat(MAX_WRAP_BYTES / 2));
  });
});

describe("the hosts double keeps the host's own rules (owner.rs, store.rs) (#830, re-review P3-7)", () => {
  /** The final (and only) chunk of a write of `envelope` over generation `expected`, as the transport sends it. */
  const putInput = (envelope: string, expected: number, change: Record<string, unknown> = {}) => {
    const plan = planFor(expected, envelope);
    return {
      vault_id: VAULT, expected_generation: expected, request_id: JSON.parse(envelope).request_id, total_bytes: Buffer.byteLength(envelope),
      offset: 0, data_b64: Buffer.from(envelope).toString("base64url"), next_link: plan.chunks[0]!.next_link, write_proof: plan.write_proof,
      ciphertext_sha256: JSON.parse(envelope).ciphertext_sha256, ...change,
    };
  };

  test("a file whose ciphertext_sha256 is not the digest of its decoded ciphertext is refused", async () => {
    const double = hostWith(1, 10);
    const good = JSON.parse(sealed(2, 100)) as Record<string, unknown>;
    // The digest of the base64url text, not of the bytes it encodes: what a sealer that hashed the wrong thing would send.
    const wrong = JSON.stringify({ ...good, ciphertext_sha256: createHash("sha256").update(String(good.ciphertext)).digest("hex") });
    await expect(double.call(VAULT_OWNER_PUT_CHUNK_ACTION, { host_id: "host-a", input: putInput(wrong, 1) })).rejects.toThrow();
    expect(JSON.parse(double.hosts.get("host-a")!.vaults.get(VAULT)!.envelope).generation).toBe(1);
  });

  test("a chunk in non-canonical base64url is refused", async () => {
    const double = hostWith(1, 10);
    const next = sealed(2, 100);
    const text = Buffer.from(next).toString("base64url");
    // Padding is not base64url as the host reads it.
    await expect(double.call(VAULT_OWNER_PUT_CHUNK_ACTION, { host_id: "host-a", input: putInput(next, 1, { data_b64: `${text}==` }) })).rejects.toThrow();
  });

  test("a vault id the host cannot make is refused on every owner action, and as a list cursor", async () => {
    const double = hostWith(1, 10);
    for (const [action, input] of [
      [VAULT_OWNER_GET_CHUNK_ACTION, { vault_id: "vault_X", offset: 0, max_bytes: 10 }],
      ["secrets.vault.owner_head", { vault_id: `vault_${"A".repeat(32)}` }],
      ["secrets.vault.owner_list", { after: "../vault" }],
    ] as const) await expect(double.call(action, { host_id: "host-a", input })).rejects.toThrow();
  });

  test("the same final file sent again is an idempotent retry, with the stored generation", async () => {
    const double = hostWith(1, 10);
    const next = sealed(2, 100);
    const transport = createConnectionTransport(double.call);
    await transport.put("host-a", VAULT, 1, next, planFor(1, next));
    const replies: Record<string, unknown>[] = [];
    const call: CallAction = async (id, routed) => { const reply = await double.call(id, routed); replies.push(reply); return reply; };
    await createConnectionTransport(call).put("host-a", VAULT, 1, next, planFor(1, next));
    expect(replies.at(-1)!.receipt).toMatchObject({ generation: 2, idempotent_retry: true });
  });

  test("a deleted vault is not listed, and its head, chunks and writes are refused", async () => {
    const double = hostWith(1, 10);
    double.hosts.get("host-a")!.deleted.add(VAULT);
    const transport = createConnectionTransport(double.call);
    expect((await transport.list("host-a")).vaults).toEqual([]);
    await expect(transport.get("host-a", VAULT, 0)).rejects.toThrow();
    await expect(double.call("secrets.vault.owner_head", { host_id: "host-a", input: { vault_id: VAULT } })).rejects.toThrow();
    const next = sealed(2, 100);
    await expect(double.call(VAULT_OWNER_PUT_CHUNK_ACTION, { host_id: "host-a", input: putInput(next, 1) })).rejects.toThrow();
  });
});

describe("a create sent again after its reply was lost is a retry, as on the host (#830, round-3 P3-1)", () => {
  /** A create of `first` with `wrap`, signed for that wrap. */
  const create = (first: string, wrap: string): [UploadPlan, string] => [planFor(0, first, wrap), wrap];

  test("the same create again (key, wrap and file) succeeds with an idempotent receipt and changes nothing", async () => {
    const double = createHostsDouble(["host-a"], UNSIGNED);
    const first = sealed(1, 600);
    const wrap = "{\"wrap\":1}";
    const transport = createConnectionTransport(double.call);
    await transport.put("host-a", VAULT, 0, first, ...create(first, wrap));
    // The reply was lost on the way: the device sends the very same create again.
    const replies: Record<string, unknown>[] = [];
    const call: CallAction = async (id, routed) => { const reply = await double.call(id, routed); replies.push(reply); return reply; };
    await createConnectionTransport(call).put("host-a", VAULT, 0, first, ...create(first, wrap));
    expect(replies.at(-1)!.receipt).toMatchObject({ generation: 1, idempotent_retry: true });
    expect(double.hosts.get("host-a")!.vaults.get(VAULT)).toEqual({ envelope: first, writePublicKey: KEY, wrap });
  });

  test("a create again with another wrap or another file is not the same create, and is refused", async () => {
    const double = createHostsDouble(["host-a"], UNSIGNED);
    const first = sealed(1, 600);
    const transport = createConnectionTransport(double.call);
    await transport.put("host-a", VAULT, 0, first, ...create(first, "{\"wrap\":1}"));
    await expect(transport.put("host-a", VAULT, 0, first, ...create(first, "{\"wrap\":2}"))).rejects.toThrow();
    const other = sealed(1, 600, VAULT, "req-other");
    await expect(transport.put("host-a", VAULT, 0, other, ...create(other, "{\"wrap\":1}"))).rejects.toThrow();
    expect(double.hosts.get("host-a")!.vaults.get(VAULT)!.wrap).toBe("{\"wrap\":1}");
  });
});
