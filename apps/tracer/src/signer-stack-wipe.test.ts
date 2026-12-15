// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shipped roster signer leaves no copy of the person's seed, or of a link's secret, in its memory once it is
 * freed (#801 L1 b).
 *
 * Rust wipes a key where it is dropped, but each move of a key through a function's frame leaves the old bytes on
 * the WebAssembly stack, in the same linear memory any later reader of the module sees. The review found the whole
 * 64-byte seed 6.4 KiB under the stack top after `free`. The signer now does its secret work in a frame below each
 * binding and wipes that region (`wasm::scrubbed` in `crates/infraternal-browser-signer/src/signer.rs`), and boxes
 * its key so only a pointer comes back up. These tests run the vendored module the page loads, with random secrets,
 * and search the module's whole memory for them afterwards. The successful paths (a signed genesis, a signed join
 * answer) need a host's possession proof and a keeper's delegation no bun test can make, so they run on the fixture
 * the signer crate writes and checks (`crates/infraternal-browser-signer/tests/fixtures/signing.txt`), with the
 * seed derived from a public label rather than stored.
 */
import { beforeAll, expect, test } from "bun:test";
import initSigner from "../../../packages/browser-signer/vendor/infraternal_browser_signer";
import { beforeSecret } from "./join-engine";

/** The vendored signer's own exports: its linear memory and the stack pointer it moves. */
type SignerModule = {
  memory: WebAssembly.Memory;
  __wbindgen_add_to_stack_pointer(delta: number): number;
};

/** A signer made from a seed, as the vendored module exports it. */
type Signer = {
  public_key(): Uint8Array;
  sign_genesis(offer: Uint8Array, account: Uint8Array): { bytes(): Uint8Array; free(): void };
  answer_join(
    secret: Uint8Array, offer: Uint8Array, identityKey: Uint8Array, tagMachine: Uint8Array,
    anchor: Uint8Array, checkpoint: Uint8Array, pin: Uint8Array, origin: string, operation: string,
  ): { operation(): string; free(): void };
  free(): void;
};

/** The signing fixture's fields by name (`signer::tests::FIXTURE_FIELDS`), once read. */
let fixture: Record<string, Uint8Array>;

/** The vendored module, once loaded. */
let module: SignerModule;

/** The vendored `TabSigner` constructor, once loaded. */
let TabSigner: new (seed: Uint8Array) => Signer;

/** How far below the stack top the binding's own frames reach; the wipe starts under them. */
const BINDING_FRAMES = 4096;

/** How much stack the signer wipes under a binding (`SCRUB_BYTES` in signer.rs). */
const SCRUB_BYTES = 512 * 1024;

/** The public label the signing fixture's seed is the SHA-512 of (`FIXTURE_SEED_LABEL` in signer.rs). */
const FIXTURE_SEED_LABEL = "infraternal test fixture: not a key";

/** The byte the stack is painted with, so a test can tell untouched stack from stack a call wrote. */
const PAINT = 0xa5;

beforeAll(async () => {
  const wasm = await Bun.file(new URL("../../../packages/browser-signer/vendor/infraternal_browser_signer_bg.wasm", import.meta.url)).arrayBuffer();
  module = (await initSigner({ module_or_path: wasm })) as unknown as SignerModule;
  const signer = await import("../../../packages/browser-signer/vendor/infraternal_browser_signer");
  TabSigner = (signer as unknown as { TabSigner: typeof TabSigner }).TabSigner;
  const text = await Bun.file(new URL("../../../crates/infraternal-browser-signer/tests/fixtures/signing.txt", import.meta.url)).text();
  fixture = Object.fromEntries(text.split("\n").filter((line) => line && !line.startsWith("#")).map((line) => {
    const [name = "", hex = ""] = line.split(" ");
    return [name, Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16))];
  }));
  // The fixture stores no seed: its admin's seed is SHA-512 of a public label (`signer::tests::fixture_seed`).
  fixture.seed = new Uint8Array(await crypto.subtle.digest("SHA-512", new TextEncoder().encode(FIXTURE_SEED_LABEL)));
});

/** The stack pointer between calls, which is the top of the module's stack: nothing of the signer's is live under it. */
const stackTop = (): number => module.__wbindgen_add_to_stack_pointer(0);

/** Every offset in the module's memory where `needle` starts. */
function offsetsOf(needle: Uint8Array): number[] {
  const memory = new Uint8Array(module.memory.buffer);
  const found: number[] = [];
  const first = needle[0] ?? 0;
  for (let at = memory.indexOf(first); at >= 0 && at + needle.length <= memory.length; at = memory.indexOf(first, at + 1)) {
    let same = true;
    for (let i = 1; i < needle.length && same; i += 1) same = memory[at + i] === needle[i];
    if (same) found.push(at);
  }
  return found;
}

/** Where each named secret (and each 32-byte half of the 64-byte seed) still sits in memory; empty when wiped. */
function residue(secrets: Record<string, Uint8Array>): Record<string, number[]> {
  const left: Record<string, number[]> = {};
  for (const [name, bytes] of Object.entries(secrets)) {
    const parts: Array<[string, Uint8Array]> = bytes.length === 64
      ? [[name, bytes], [`${name} first half`, bytes.subarray(0, 32)], [`${name} second half`, bytes.subarray(32)]]
      : [[name, bytes]];
    for (const [part, needle] of parts) {
      const at = offsetsOf(needle);
      if (at.length > 0) left[part] = at;
    }
  }
  return left;
}

/** Fresh random bytes, so no fixture can match memory by chance and every run searches for new values. */
const random = (length: number): Uint8Array => crypto.getRandomValues(new Uint8Array(length));

/** Bytes of `length`, each `fill`: answer fields that only have to be present for the refusal paths. */
const bytes = (length: number, fill: number): Uint8Array => new Uint8Array(length).fill(fill);

/** Ask `signer` to answer a link under `secret`; every call here is refused, before or after the secret is parsed. */
function refusedAnswer(signer: Signer, secret: Uint8Array): string {
  try {
    signer.answer_join(
      secret, bytes(90, 1), bytes(1984, 2), bytes(32, 3), bytes(32, 4), bytes(64, 5), bytes(16, 6),
      "https://infra.example", "add",
    ).free();
    return "";
  } catch (error: unknown) {
    return error instanceof Error ? error.message : String(error);
  }
}

/**
 * Make a signer from a random seed, read its public key, have it refuse a link with an all-zero secret and one with a
 * random secret, then free it. Returns the seed and the random secret for the caller to search for; the caller's own
 * copies are the only ones that should be left.
 */
function useAndFree(): { seed: Uint8Array; secret: Uint8Array } {
  const seed = random(64);
  const secret = random(32);
  const input = seed.slice();
  const signer = new TabSigner(input);
  input.fill(0);
  expect(signer.public_key()).toHaveLength(1984);
  expect(refusedAnswer(signer, bytes(32, 0))).toStartWith("secret");
  const passed = secret.slice();
  expect(refusedAnswer(signer, passed)).toStartWith("offer");
  passed.fill(0);
  signer.free();
  return { seed, secret };
}

test("a freed signer leaves neither its seed, either half of it, nor a link's secret in the module's memory", () => {
  // Several rounds: a copy one call leaves can be overwritten by the next, so each round's values are searched for.
  for (let round = 0; round < 4; round += 1) {
    const { seed, secret } = useAndFree();
    expect(residue({ seed, secret })).toEqual({});
  }
});

test("the seed is not left behind when it is the wrong length and the signer refuses it", () => {
  const seed = random(63);
  const input = seed.slice();
  expect(() => new TabSigner(input)).toThrow("seed is not 64 bytes");
  input.fill(0);
  expect(residue({ seed })).toEqual({});
});

test("nothing a signer call wrote on the stack survives it, and none of it went deeper than the wipe reaches", () => {
  const top = stackTop();
  new Uint8Array(module.memory.buffer, 0, top).fill(PAINT);
  useAndFree();
  expect(stackTop()).toBe(top);
  const stack = new Uint8Array(module.memory.buffer, 0, top);
  // Under the binding frames every byte is either still paint (never written) or zero (wiped): a call's leftovers,
  // whatever they were (the seed, the expanded ML-DSA key, a digest), would be neither.
  const leftovers: number[] = [];
  for (let at = 0; at < top - BINDING_FRAMES; at += 1) {
    if (stack[at] !== PAINT && stack[at] !== 0) leftovers.push(at);
  }
  expect(leftovers.slice(0, 8)).toEqual([]);
  // The deepest byte written lies inside the region the wipe covers, so no call outran it.
  const deepest = stack.findIndex((byte) => byte !== PAINT);
  expect(top - deepest).toBeLessThanOrEqual(SCRUB_BYTES + BINDING_FRAMES);
  stack.fill(0);
});

/** A copy of fixture field `name`, which the call may zero or keep without touching the fixture. */
const field = (name: string): Uint8Array => {
  const value = fixture[name];
  if (!value) throw new Error(`the signing fixture has no ${name}`);
  return value.slice();
};

/**
 * With the fixture's seed: sign its genesis offer, then answer its join as an add, both successfully, then free
 * everything. These are the deepest calls the signer makes: a second key expansion for the genesis, and ML-DSA signing
 * for both.
 */
function signAndFree(): void {
  const input = field("seed");
  const signer = new TabSigner(input);
  input.fill(0);
  const genesis = signer.sign_genesis(field("genesis_offer"), field("account"));
  expect(genesis.bytes().length).toBeGreaterThan(0);
  genesis.free();
  const answer = signer.answer_join(
    field("secret"), field("offer"), field("identity_key"), field("tag_machine"),
    field("anchor"), field("checkpoint"), field("pin"), "https://infra.example", "add",
  );
  expect(answer.operation()).toBe("add");
  answer.free();
  signer.free();
}

test("a signed genesis and a signed join answer leave neither the seed nor the link's secret behind (orch g4r5 (b))", () => {
  signAndFree();
  expect(residue({ seed: field("seed"), secret: field("secret") })).toEqual({});
});

test("signing leaves nothing on the stack either, and goes no deeper than the wipe reaches (orch g4r5 (b))", () => {
  const top = stackTop();
  new Uint8Array(module.memory.buffer, 0, top).fill(PAINT);
  signAndFree();
  const stack = new Uint8Array(module.memory.buffer, 0, top);
  const leftovers: number[] = [];
  for (let at = 0; at < top - BINDING_FRAMES; at += 1) {
    if (stack[at] !== PAINT && stack[at] !== 0) leftovers.push(at);
  }
  expect(leftovers.slice(0, 8)).toEqual([]);
  const deepest = stack.findIndex((byte) => byte !== PAINT);
  expect(top - deepest).toBeLessThanOrEqual(SCRUB_BYTES + BINDING_FRAMES);
  stack.fill(0);
});

/** A copy of `bytes` whose buffer has been detached (transferred away), as a page's stale view would be. */
function detached(bytes: Uint8Array): Uint8Array {
  const view = bytes.slice();
  structuredClone(view.buffer, { transfer: [view.buffer] });
  return view;
}

test("a detached offer stops the answer before the link's secret enters the module", () => {
  const signer = new TabSigner(field("seed"));
  try {
    // The probe: straight into the generated glue, the secret is copied in first and the offer then throws before
    // Rust runs; the review found its last 24 bytes left behind.
    const probe = random(32);
    expect(() => signer.answer_join(
      probe.slice(), detached(field("offer")), field("identity_key"), field("tag_machine"),
      field("anchor"), field("checkpoint"), field("pin"), "https://infra.example", "add",
    )).toThrow();
    expect(offsetsOf(probe.subarray(8))).not.toEqual([]);
    // Through `beforeSecret`, as the engine calls it: the offer fails while it is copied, and the secret never goes in.
    const secret = random(32);
    expect(() => {
      const [offer, identityKey, tagMachine, anchor, checkpoint, pin] = beforeSecret(
        detached(field("offer")), field("identity_key"), field("tag_machine"), field("anchor"), field("checkpoint"), field("pin"),
      );
      signer.answer_join(secret.slice(), offer, identityKey, tagMachine, anchor, checkpoint, pin, "https://infra.example", "add").free();
    }).toThrow();
    expect(offsetsOf(secret.subarray(8))).toEqual([]);
  } finally {
    signer.free();
  }
});
