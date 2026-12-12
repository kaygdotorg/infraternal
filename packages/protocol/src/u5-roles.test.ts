/** Checks the U5 TS mirror against the shared vectors in contracts/vectors/u5 (contracts/u5-roles.md, #801). */

import { expect, test } from "bun:test";
import {
  ROLE_TAG_DOMAIN,
  ROLE_TAGS,
  decodeStatement,
  encodeHostKeyRotation,
  encodeSetHostTags,
  encodeStatement,
  fromHex,
  roleOfTag,
  toHex,
  type Capability,
  type HostRole,
  type Reason,
  type Statement,
} from "./u5-roles";

/** The shared vector file, written by contracts/vectors/u5/generate.py. */
const vectorsUrl = new URL("../../../contracts/vectors/u5/vectors.txt", import.meta.url);

/** The vectors by name, as hex. */
async function vectors(): Promise<Map<string, string>> {
  const text = await Bun.file(vectorsUrl).text();
  return new Map(
    text
      .trim()
      .split("\n")
      .map((line) => line.split(" ") as [string, string]),
  );
}

/** One named vector. */
function named(all: Map<string, string>, name: string): string {
  const value = all.get(name);
  if (value === undefined) throw new Error(`no vector ${name}`);
  return value;
}

/** SHA-256 of a label, hex. */
async function sha256(text: string): Promise<string> {
  return toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

/** The vectors' statements, by vector name. */
async function statements(all: Map<string, string>): Promise<Array<[string, Statement]>> {
  const head = {
    deployment: "11".repeat(32),
    host: "22".repeat(16),
    rosterGeneration: "33".repeat(64),
    issuedAt: 1_765_400_000n,
  };
  const lines = (Object.keys(ROLE_TAGS) as HostRole[])
    .map((role): Capability => {
      const refusal: Reason | undefined =
        role === "relay" ? "not-in-mesh" : role === "ui" ? "platform-unsupported" : undefined;
      return refusal === undefined ? { role: ROLE_TAGS[role] } : { role: ROLE_TAGS[role], refusal };
    })
    .sort((a, b) => (a.role < b.role ? -1 : 1));
  return [
    ["statement.capability", { ...head, body: { kind: "capability", lines } }],
    ["statement.status_applied", { ...head, body: { kind: "roleStatus", role: ROLE_TAGS.secrets, state: "applied" } }],
    [
      "statement.status_refused",
      { ...head, body: { kind: "roleStatus", role: ROLE_TAGS.relay, state: "refused", reason: "not-in-mesh" } },
    ],
    ["statement.status_released", { ...head, body: { kind: "roleStatus", role: ROLE_TAGS.backup, state: "released" } }],
    [
      "statement.save_receipt",
      {
        ...head,
        body: {
          kind: "saveReceipt",
          vault: "vault_00112233445566778899aabbccddeeff",
          expectedGeneration: 6n,
          generation: 7n,
          writeDigest: await sha256("write message"),
          writeKey: named(all, "key_sha256"),
          ciphertextSha256: await sha256("ciphertext"),
        },
      },
    ],
  ];
}

test("role tags are the hash of their names and match the vectors", async () => {
  const all = await vectors();
  for (const role of Object.keys(ROLE_TAGS) as HostRole[]) {
    const input = new TextEncoder().encode(`${ROLE_TAG_DOMAIN}\0${role}`);
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-512", input));
    expect(toHex(digest.subarray(0, 16))).toBe(ROLE_TAGS[role]);
    expect(named(all, `role_tag.${role}`)).toBe(ROLE_TAGS[role]);
    expect(roleOfTag(ROLE_TAGS[role])).toBe(role);
  }
  expect(roleOfTag("44".repeat(16))).toBe(undefined);
});

test("the key short form is SHA-256 of the raw composite key", async () => {
  const all = await vectors();
  const key = fromHex(named(all, "key"), 1984);
  expect(toHex(new Uint8Array(await crypto.subtle.digest("SHA-256", key.slice().buffer)))).toBe(named(all, "key_sha256"));
});

test("statements encode to the vectors and read back", async () => {
  const all = await vectors();
  for (const [name, statement] of await statements(all)) {
    const bytes = encodeStatement(statement);
    expect(toHex(bytes)).toBe(named(all, name));
    expect(decodeStatement(bytes)).toEqual(statement);
  }
});

test("malformed statements are refused", async () => {
  const all = await vectors();
  const applied = fromHex(named(all, "statement.status_applied"), 143);
  const refusedWithoutReason = applied.slice();
  refusedWithoutReason[140] = 2;
  const unknownReason = fromHex(named(all, "statement.status_refused"), 143);
  unknownReason[142] = 0xff;
  const trailing = new Uint8Array([...applied, 0]);
  const marker = applied.slice();
  marker[3] = 0x39;
  for (const bytes of [refusedWithoutReason, unknownReason, trailing, marker]) {
    expect(() => decodeStatement(bytes)).toThrow();
  }
});

test("operations encode to the vectors", async () => {
  const all = await vectors();
  const host = "22".repeat(16);
  expect(toHex(encodeSetHostTags(host, ["44".repeat(16), ROLE_TAGS.secrets], await sha256("report")))).toBe(
    named(all, "op.set_host_tags"),
  );
  expect(toHex(encodeSetHostTags(host, ["44".repeat(16)]))).toBe(named(all, "op.set_host_tags_plain"));
  expect(() => encodeSetHostTags(host, [ROLE_TAGS.ui, ROLE_TAGS.ui])).toThrow();
  const key = fromHex(named(all, "key"), 1984);
  expect(toHex(encodeHostKeyRotation(host, key, "55".repeat(32), 1_765_400_000n))).toBe(
    named(all, "op.rotate_host_key"),
  );
});
