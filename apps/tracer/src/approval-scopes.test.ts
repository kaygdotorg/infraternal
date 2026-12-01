// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The approval page shows every key scope a sign-in can ask for (#643, #686). The sign-in crate holds the list the
 * command-line client and the server use; the browser keeps its own copy, and a scope missing from it makes the page refuse
 * the whole request, so no passkey tap could ever approve that key; a scope the crate dropped must not stay in the browser
 * either. These tests read the crate's list and compare it with the browser's in both directions, so the two cannot drift.
 */
import { afterEach, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { DEVICE_APPROVAL_SCOPES, inspectDeviceApproval } from "./auth";

/** A user code of the shape the server makes. */
const CODE = "AbCdEfGhIjKlMnOp";
/** The fetch of the test runner, put back after each test. */
const realFetch = globalThis.fetch;
afterEach(() => { globalThis.fetch = realFetch; });

/** The string literals of one scope array of the sign-in crate. */
function declared(source: string, name: string): string[] {
  const list = new RegExp(`pub const ${name}: \\[&str; (\\d+)\\] = \\[([^\\]]*)\\];`).exec(source);
  const scopes = [...(list?.[2] ?? "").matchAll(/"([a-z:-]+)"/g)].map((found) => found[1]!);
  expect(scopes.length, name).toBe(Number(list?.[1]));
  return scopes;
}

/** The sign-in crate's source text. */
const crate = (): string => readFileSync(new URL("../../../crates/infraternal-sign-in/src/lib.rs", import.meta.url), "utf8");

test("the browser lists exactly the scopes the sign-in crate lists, no more and no fewer", () => {
  const scopes = [...declared(crate(), "SCOPES"), ...declared(crate(), "ADDITIONAL_SCOPES")];
  expect([...DEVICE_APPROVAL_SCOPES].sort()).toEqual([...scopes].sort());
});

test("every scope a sign-in can request is shown for approval", async () => {
  const source = crate();
  const scopes = [...declared(source, "SCOPES"), ...declared(source, "ADDITIONAL_SCOPES")];
  const answer = { device: "laptop", scopes, lifetime_seconds: 86400 };
  globalThis.fetch = Object.assign(async () => Response.json(answer), { preconnect: realFetch.preconnect }) as typeof fetch;
  expect(await inspectDeviceApproval(CODE, "sign_in")).toMatchObject({ kind: "sign_in", scopes });
});
