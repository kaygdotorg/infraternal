// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The sealed IXP1 vector (#897 FA2): `sealed.txt` is exactly what `sealed.ts` makes with
 * WebCrypto, it opens to the three-floor IXP1 under its own request's AAD, and it does not open
 * under another request's. The Rust codec checks the same file from its side.
 */
import { describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { formatSealed, fromHex, sealedVector, toHex, vectorField } from "./sealed";

/** The FA1 generator's vectors: the seal inputs and the three-floor IXP1. */
const vectors = readFileSync(join(import.meta.dir, "vectors.txt"), "utf8");
/** The committed sealed vector this test regenerates and opens. */
const sealedText = readFileSync(join(import.meta.dir, "sealed.txt"), "utf8");

/** One `key=value` line of `sealed.txt`. */
function sealedField(key: string): Uint8Array<ArrayBuffer> {
  const line = sealedText.split("\n").find((l) => l.startsWith(`${key}=`));
  if (line === undefined) {
    throw new Error(`no ${key} in sealed.txt`);
  }
  return fromHex(line.slice(key.length + 1));
}

/** Open `sealed` with WebCrypto under `aadKey`'s AAD and `keyKey`'s derived key from vectors.txt. */
async function open(sealed: Uint8Array<ArrayBuffer>, aadKey: string, keyKey: string): Promise<Uint8Array> {
  const key = await crypto.subtle.importKey(
    "raw",
    fromHex(vectorField(vectors, "seal", keyKey)),
    "AES-GCM",
    false,
    ["decrypt"],
  );
  return new Uint8Array(
    await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: sealed.slice(32, 44), additionalData: fromHex(vectorField(vectors, "seal", aadKey)) },
      key,
      sealed.slice(44),
    ),
  );
}

describe("first-anchor sealed vector", () => {
  test("sealed.txt is exactly what sealed.ts makes", async () => {
    expect(formatSealed(await sealedVector(vectors))).toBe(sealedText);
  });

  test("it opens to the three-floor IXP1 and is 516 bytes", async () => {
    const sealed = sealedField("sealed");
    expect(sealed.length).toBe(516);
    expect(toHex(await open(sealed, "aad", "seal_key"))).toBe(vectorField(vectors, "pair_payload", "ixp1"));
  });

  test("another request's AAD and key do not open it", async () => {
    await expect(open(sealedField("sealed"), "aad_other_request", "seal_key_other_request")).rejects.toThrow();
    await expect(open(sealedField("sealed"), "aad_other_request", "seal_key")).rejects.toThrow();
    const other = sealedField("sealed_other_request");
    await expect(open(other, "aad", "seal_key")).rejects.toThrow();
    expect(toHex(await open(other, "aad_other_request", "seal_key_other_request"))).toBe(
      vectorField(vectors, "pair_payload", "ixp1"),
    );
  });

  test("one flipped byte anywhere in the body refuses", async () => {
    const sealed = sealedField("sealed");
    for (const at of [44, 200, sealed.length - 1]) {
      const bad = sealed.slice();
      bad[at] = (bad[at] ?? 0) ^ 1;
      await expect(open(bad, "aad", "seal_key")).rejects.toThrow();
    }
  });
});
