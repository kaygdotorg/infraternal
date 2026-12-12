// SPDX-License-Identifier: AGPL-3.0-only
/**
 * Unit tests for the roster signer loader (#801 U5): a failed fetch rejects and is not kept, so
 * the next genesis attempt fetches again instead of reusing the failure.
 */

import { expect, test } from "bun:test";
import { loadBrowserSignerWasm } from "./index";

test("a failed signer fetch rejects and the next load fetches again", async () => {
  const asked: string[] = [];
  const refusing = (async (input: RequestInfo | URL) => {
    asked.push(String(input));
    return new Response("gone", { status: 404 });
  }) as typeof fetch;
  await expect(loadBrowserSignerWasm("https://example.invalid/signer.wasm", refusing)).rejects.toThrow("404");
  await expect(loadBrowserSignerWasm("https://example.invalid/signer.wasm", refusing)).rejects.toThrow("404");
  expect(asked).toEqual(["https://example.invalid/signer.wasm", "https://example.invalid/signer.wasm"]);
});
