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

/** Read the scope literals and named string constants in a sign-in crate array. */
function declared(source: string, name: string): string[] {
  const list = new RegExp(`pub const ${name}: \\[&str; (\\d+)\\] = \\[([^\\]]*)\\];`).exec(source);
  const scopes = (list?.[2] ?? "").split(",").map((entry) => entry.trim()).filter(Boolean).map((entry) => {
    if (entry.startsWith('"') && entry.endsWith('"')) return entry.slice(1, -1);
    const constant = /^[A-Z][A-Z0-9_]*$/.test(entry)
      ? new RegExp(`pub const ${entry}: &str = "([a-z:-]+)";`).exec(source)
      : null;
    if (!constant?.[1]) throw new Error(`Unknown scope in ${name}: ${entry}`);
    return constant[1];
  });
  expect(scopes.length, name).toBe(Number(list?.[1]));
  return scopes;
}

test("named scopes count toward the browser comparison", () => {
  const source = 'pub const ADMIN_WINDOW_SCOPE: &str = "security:admin-window";\n'
    + 'pub const ADDITIONAL_SCOPES: [&str; 2] = ["people:read", ADMIN_WINDOW_SCOPE,];';
  expect(declared(source, "ADDITIONAL_SCOPES")).toEqual(["people:read", "security:admin-window"]);
});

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
