// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shipped browser peer leaves no copy of a join link's secret in its memory once it has checked a request (#801
 * L1 b, orch g4r5 (e)).
 *
 * The link's secret is a bearer secret: whoever reads it can tag and answer for the device. `JoinRequest` zeroes the
 * buffer it is handed, but the check itself (the parsed key, the tag's HMAC state) leaves copies on the WebAssembly
 * stack, in the module's linear memory. The peer now runs the check in a frame below the binding and wipes that region
 * (`crates/infraternal-browser-peer/src/stack_wipe.rs`). These tests run the vendored module the page loads: a request
 * refused at its tag with a random secret, and one opened for real from the signer crate's fixture
 * (`crates/infraternal-browser-signer/tests/fixtures/signing.txt`), and then search the module's whole memory.
 */
import { beforeAll, expect, test } from "bun:test";
import initPeer from "../../../packages/browser-peer/vendor/infraternal_browser_peer";
import { beforeSecret } from "./join-engine";

/** The vendored peer's own exports: its linear memory and the stack pointer it moves. */
type PeerModule = {
  memory: WebAssembly.Memory;
  __wbindgen_add_to_stack_pointer(delta: number): number;
};

/** A checked join request, as the vendored module exports it. */
type Request = { name(): string; free(): void };

/** The vendored module, once loaded. */
let module: PeerModule;

/** The vendored `JoinRequest` constructor, once loaded. */
let JoinRequest: new (secret: Uint8Array, offer: Uint8Array, identityKey: Uint8Array, tagMachine: Uint8Array) => Request;

/** The signing fixture's fields by name, once read. */
let fixture: Record<string, Uint8Array>;

/** How far below the stack top the binding's own frames reach; the wipe starts under them. */
const BINDING_FRAMES = 4096;

/** How much stack the peer wipes under a binding (`SCRUB_BYTES` in stack_wipe.rs). */
const SCRUB_BYTES = 512 * 1024;

/** The byte the stack is painted with, so a test can tell untouched stack from stack a call wrote. */
const PAINT = 0xa5;

beforeAll(async () => {
  const root = (path: string): URL => new URL(`../../../${path}`, import.meta.url);
  module = (await initPeer({ module_or_path: await Bun.file(root("packages/browser-peer/vendor/infraternal_browser_peer_bg.wasm")).arrayBuffer() })) as unknown as PeerModule;
  const peer = await import("../../../packages/browser-peer/vendor/infraternal_browser_peer");
  JoinRequest = (peer as unknown as { JoinRequest: typeof JoinRequest }).JoinRequest;
  const text = await Bun.file(root("crates/infraternal-browser-signer/tests/fixtures/signing.txt")).text();
  fixture = Object.fromEntries(text.split("\n").filter((line) => line && !line.startsWith("#")).map((line) => {
    const [name = "", hex = ""] = line.split(" ");
    return [name, Uint8Array.from(hex.match(/../g) ?? [], (pair) => Number.parseInt(pair, 16))];
  }));
});

/** A copy of fixture field `name`, which the call may zero without touching the fixture. */
const field = (name: string): Uint8Array => {
  const value = fixture[name];
  if (!value) throw new Error(`the signing fixture has no ${name}`);
  return value.slice();
};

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

/** Open a request for `secret` over the fixture's offer; the tag only matches the fixture's own secret. */
function open(secret: Uint8Array): string {
  try {
    const request = new JoinRequest(secret, field("offer"), field("identity_key"), field("tag_machine"));
    const name = request.name();
    request.free();
    return name;
  } catch (error: unknown) {
    return error instanceof Error ? error.message : String(error);
  }
}

test("a request refused at its tag leaves no copy of the link's secret in the module's memory", () => {
  for (let round = 0; round < 4; round += 1) {
    const secret = crypto.getRandomValues(new Uint8Array(32));
    expect(open(secret.slice())).toStartWith("offer");
    expect(offsetsOf(secret)).toEqual([]);
  }
});

test("a request opened with its real secret leaves no copy of that secret in the module's memory", () => {
  expect(open(field("secret"))).toBe("build-09");
  expect(offsetsOf(field("secret"))).toEqual([]);
});

test("nothing the check wrote on the stack survives it, and none of it went deeper than the wipe reaches", () => {
  const top = module.__wbindgen_add_to_stack_pointer(0);
  new Uint8Array(module.memory.buffer, 0, top).fill(PAINT);
  open(field("secret"));
  open(crypto.getRandomValues(new Uint8Array(32)));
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

test("a detached offer stops the check before the secret enters the module", () => {
  // The probe: straight into the generated glue, the secret is copied in first and the offer then throws, before
  // Rust runs, so the copy is never wiped.
  const probe = crypto.getRandomValues(new Uint8Array(32));
  expect(() => new JoinRequest(probe.slice(), detached(field("offer")), field("identity_key"), field("tag_machine"))).toThrow();
  expect(offsetsOf(probe)).not.toEqual([]);
  // Through `beforeSecret`, as the engine calls it: the offer fails while it is copied, and the secret never goes in.
  const secret = crypto.getRandomValues(new Uint8Array(32));
  expect(() => {
    const [offer, identityKey, tagMachine] = beforeSecret(detached(field("offer")), field("identity_key"), field("tag_machine"));
    new JoinRequest(secret.slice(), offer, identityKey, tagMachine).free();
  }).toThrow();
  expect(offsetsOf(secret)).toEqual([]);
});
