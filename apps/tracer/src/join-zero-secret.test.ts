// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The shipped WebAssembly refuses a join secret that is all zero, before it looks at anything else (#801 L1 b).
 *
 * Thirty-two zero bytes are no secret: anyone can tag under them, and a wiped copy looks the same. The Rust parser
 * refuses them (`JoinSecret::from_bytes`, c50e6b30f7), but the page runs the vendored builds, so this calls the
 * vendored exports themselves: the browser peer's `JoinRequest` (the review's tag check) and the roster signer's
 * `TabSigner.answer_join` (the Approve answer). Both must refuse as `secret`, not reach the offer check with the zeros.
 */
import { beforeAll, expect, test } from "bun:test";
import initPeer from "../../../packages/browser-peer/vendor/infraternal_browser_peer";
import initSigner from "../../../packages/browser-signer/vendor/infraternal_browser_signer";

/** The browser peer's `JoinRequest`, once its WebAssembly is in. */
let JoinRequest: new (secret: Uint8Array, offer: Uint8Array, identityKey: Uint8Array, tagMachine: Uint8Array) => { free(): void };

/** The roster signer's `TabSigner`, once its WebAssembly is in. */
let TabSigner: new (seed: Uint8Array) => {
  answer_join(
    secret: Uint8Array, offer: Uint8Array, identityKey: Uint8Array, tagMachine: Uint8Array,
    anchor: Uint8Array, checkpoint: Uint8Array, pin: Uint8Array, origin: string, operation: string,
  ): { free(): void };
  free(): void;
};

beforeAll(async () => {
  const vendor = (path: string): Promise<ArrayBuffer> => Bun.file(new URL(`../../../packages/${path}`, import.meta.url)).arrayBuffer();
  await initPeer({ module_or_path: await vendor("browser-peer/vendor/infraternal_browser_peer_bg.wasm") });
  await initSigner({ module_or_path: await vendor("browser-signer/vendor/infraternal_browser_signer_bg.wasm") });
  const peer = await import("../../../packages/browser-peer/vendor/infraternal_browser_peer");
  const signer = await import("../../../packages/browser-signer/vendor/infraternal_browser_signer");
  JoinRequest = (peer as unknown as { JoinRequest: typeof JoinRequest }).JoinRequest;
  TabSigner = (signer as unknown as { TabSigner: typeof TabSigner }).TabSigner;
});

/** What `run` threw, as text, or "" when it returned. */
function thrown(run: () => void): string {
  try {
    run();
    return "";
  } catch (error: unknown) {
    return error instanceof Error ? error.message : String(error);
  }
}

/** Bytes of `length`, each `fill`: the offer and keys only have to be present, the secret is refused first. */
const bytes = (length: number, fill: number): Uint8Array => new Uint8Array(length).fill(fill);

test("the shipped browser peer refuses an all-zero join secret as `secret`", () => {
  const refusal = thrown(() => new JoinRequest(bytes(32, 0), bytes(90, 1), bytes(1984, 2), bytes(32, 3)).free());
  expect(refusal).toStartWith("secret");
});

test("the shipped roster signer refuses an all-zero join secret as `secret`", () => {
  const signer = new TabSigner(bytes(64, 7));
  try {
    const refusal = thrown(() => signer.answer_join(
      bytes(32, 0), bytes(90, 1), bytes(1984, 2), bytes(32, 3), bytes(32, 4), bytes(64, 5), bytes(16, 6),
      "https://infra.example", "add",
    ).free());
    expect(refusal).toStartWith("secret");
  } finally {
    signer.free();
  }
});
