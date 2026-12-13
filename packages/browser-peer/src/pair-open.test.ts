// SPDX-License-Identifier: AGPL-3.0-only
/**
 * The extension's pairing open (`pair-open.ts`, #897 FA2) against the first-anchor vectors.
 *
 * Two halves:
 * - **The Web Crypto half and the order**, with a stand-in codec that knows only the vector's
 *   AAD and length bounds. It opens `sealed.txt` from the account key, maps every crypto failure to
 *   `seal_open`, never reaches the plaintext check after an earlier refusal, and zeroes the
 *   plaintext. It runs everywhere.
 * - **The whole chain with the real codec**: the browser-peer WASM's `checkPairIds` under `pairAad`,
 *   `checkSealedLength` and `checkPairPlaintext` around the same Web Crypto. It covers the positive
 *   vector and every refusal: `aad_id`, both `sealed_length` bounds, `seal_open`, every refused
 *   IXP1 sealed under the vector key, `nonce_mismatch`, `passkey_digest_mismatch`, each floor
 *   merge and `passkey_floor_conflict`. The Rust tests check the same vectors through
 *   `open_pair_payload`. These tests need a vendor build that has the exports. They are skipped on
 *   an older vendor build unless `INFRATERNAL_REQUIRE_PAIR_CODEC=1` is set, which the build host
 *   sets after it rebuilds the vendor files. Then a missing export fails.
 */
import { beforeAll, describe, expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import * as peer from "../vendor/infraternal_browser_peer";
import { fromHex, toHex, vectorField } from "../../../contracts/vectors/first-anchor/sealed";
import { importPairingDek, openPairSeal, pairAad, PairOpenError, readPairPayload, type OpenedPair, type PairCodec, type PairRequest } from "./pair-open";
import { DetachedBytesError, ownCopy, TooLongBytesError } from "./own-bytes";

/** The first-anchor vectors folder. */
const VECTOR_DIR = join(import.meta.dir, "../../../contracts/vectors/first-anchor");
/** `vectors.txt`, FA1's generator output. */
const vectors = readFileSync(join(VECTOR_DIR, "vectors.txt"), "utf8");
/** `sealed.txt`, the Web Crypto sealed vector. */
const sealedText = readFileSync(join(VECTOR_DIR, "sealed.txt"), "utf8");

/** One `key=value` line of `sealed.txt`. */
function sealedField(key: string): Uint8Array<ArrayBuffer> {
  const line = sealedText.split("\n").find((l) => l.startsWith(`${key}=`));
  if (line === undefined) throw new Error(`no ${key} in sealed.txt`);
  return fromHex(line.slice(key.length + 1));
}

/** The lines of one `[section]` of `vectors.txt`, comments dropped. */
function sectionLines(section: string): string[] {
  const out: string[] = [];
  let current = "";
  for (const line of vectors.split("\n")) {
    const header = /^\[(.+)\]$/.exec(line);
    if (header) {
      current = header[1] ?? "";
      continue;
    }
    if (current === section && line !== "" && !line.startsWith("#")) out.push(line);
  }
  if (out.length === 0) throw new Error(`no [${section}] in vectors.txt`);
  return out;
}

/** The `name=value` fields of one vector line. */
function fields(line: string): Map<string, string> {
  return new Map(
    line
      .split(" ")
      .filter((part) => part.includes("="))
      .map((part) => [part.slice(0, part.indexOf("=")), part.slice(part.indexOf("=") + 1)] as [string, string]),
  );
}

/** A `[seal]` field as bytes. */
const seal = (key: string) => fromHex(vectorField(vectors, "seal", key));
/** A `[seal]` field as text. */
const sealText = (key: string) => vectorField(vectors, "seal", key);
/** A `[pair_payload]` field as bytes. */
const payload = (key: string) => fromHex(vectorField(vectors, "pair_payload", key));

/** The vector's pending request: its IDs, nonce and the served manifest digest, no stored floor. */
function vectorRequest(overrides: Partial<PairRequest> = {}): PairRequest {
  return {
    userId: sealText("user_id"),
    requestId: sealText("request_id"),
    nonce: payload("nonce"),
    passkeyDigest: payload("passkey_digest"),
    ...overrides,
  };
}

/** The vector account key, imported the way the extension must import it. */
const vectorDek = () => importPairingDek(seal("account_dek"));

/** Seal `plaintext` under the vector's salt, nonce and request AAD, with Web Crypto only. */
async function sealUnderVector(plaintext: Uint8Array<ArrayBuffer>): Promise<Uint8Array<ArrayBuffer>> {
  const aad = seal("aad");
  const ikm = await crypto.subtle.importKey("raw", seal("account_dek"), "HKDF", false, ["deriveKey"]);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: seal("seal_salt"), info: aad },
    ikm,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  const body = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: seal("seal_nonce"), additionalData: aad, tagLength: 128 }, key, plaintext),
  );
  const out = new Uint8Array(44 + body.length);
  out.set(seal("seal_salt"), 0);
  out.set(seal("seal_nonce"), 32);
  out.set(body, 44);
  return out;
}

/** The reason an open refused with; fails the test if it did not refuse with a {@link PairOpenError}. */
async function refusal(open: Promise<unknown>): Promise<string> {
  try {
    await open;
  } catch (error) {
    if (error instanceof PairOpenError) return error.reason;
    throw error;
  }
  throw new Error("the open did not refuse");
}

/** One call a stand-in codec saw. */
type Call = "checkPairIds" | "checkSealedLength" | "checkPairPlaintext";

/**
 * A codec that knows only the vector: its AAD for the vector's IDs and the contract's length
 * bounds. Its plaintext check returns the plaintext's hex, or throws `plaintextRefusal`. It records
 * each call and keeps the plaintext buffer it was handed, to check that it is zeroed afterwards.
 */
function standIn(plaintextRefusal?: string) {
  const calls: Call[] = [];
  const handed: Uint8Array[] = [];
  const lengthChecked: Uint8Array[] = [];
  const codec: PairCodec = {
    checkPairIds(userId, requestId) {
      calls.push("checkPairIds");
      if (userId === sealText("user_id") && (requestId === sealText("request_id") || requestId === sealText("request_id_other"))) return;
      throw "aad_id";
    },
    checkSealedLength(sealed) {
      calls.push("checkSealedLength");
      lengthChecked.push(sealed);
      if (sealed.byteLength < 378 || sealed.byteLength > 47_482) throw "sealed_length";
    },
    checkPairPlaintext(plaintext) {
      calls.push("checkPairPlaintext");
      handed.push(plaintext);
      if (plaintextRefusal !== undefined) throw plaintextRefusal;
      return true;
    },
  };
  return { codec, calls, handed, lengthChecked };
}

/** The vector's floors as `[vault_id, min_generation]` lines of `[pair_payload]`. */
const vectorFloors = () =>
  sectionLines("pair_payload")
    .filter((line) => line.startsWith("vault_floor="))
    .map((line) => line.slice("vault_floor=".length).split(" ") as [string, string]);

/** Fail unless `opened` holds exactly the vector IXP1's fields. */
function expectVectorPayload(opened: OpenedPair): void {
  expect(toHex(opened.anchorRecord.bytes)).toBe(vectorField(vectors, "anchor_record", "anchor_record"));
  expect(opened.passkeyGeneration).toBe(BigInt(vectorField(vectors, "pair_payload", "passkey_generation")));
  expect(opened.vaultFloors).toEqual(vectorFloors().map(([vaultId, min]) => ({ vaultId, minGeneration: BigInt(min) })));
}

describe("pair open: the IXP1 reader", () => {
  test("the vector IXP1 reads as its passkey generation, anchor record and three floors", () => {
    const opened = readPairPayload(payload("ixp1"), true);
    expectVectorPayload(opened);
    expect(opened.takePasskeyFloor).toBe(true);
    expect(readPairPayload(payload("ixp1"), false).takePasskeyFloor).toBe(false);
  });

  test("the no-vault IXP1 reads with no floors", () => {
    const opened = readPairPayload(fromHex(vectorField(vectors, "pair_payload_no_vaults", "ixp1")), false);
    expect(opened.vaultFloors).toEqual([]);
    expect(opened.passkeyGeneration).toBe(1n);
  });

  test("the fields are copies, and a length that disagrees with the count is a caller bug", () => {
    const ixp1 = payload("ixp1");
    const opened = readPairPayload(ixp1, true);
    ixp1.fill(0);
    expectVectorPayload(opened);
    expect(() => readPairPayload(payload("ixp1").slice(0, -1), true)).toThrow("input: ");
  });
});

describe("pair open: the r3d final pass (#897)", () => {
  test("the payload reader passes only a real boolean through: a caller object is refused, never returned", () => {
    const ixp1 = fromHex(vectorField(vectors, "pair_payload", "ixp1"));
    for (const bad of [new Uint8Array(1), new Boolean(false), "true", 1, null, undefined]) {
      expect(() => readPairPayload(ixp1, bad as unknown as boolean)).toThrow("input: takePasskeyFloor is not a boolean");
    }
    expect(readPairPayload(ixp1, true).takePasskeyFloor).toBe(true);
  });

  test("ownCopy enforces its limit on its own measurement, before it allocates, with a static error", () => {
    expect(() => ownCopy(new Uint8Array(65), 64)).toThrow(TooLongBytesError);
    expect(() => ownCopy(new Uint8Array(65), 64)).toThrow("input: bytes are too long");
    expect(ownCopy(new Uint8Array(64), 64).length).toBe(64);
  });

  test("the copy-failure texts are the two fixed input texts", () => {
    expect(new DetachedBytesError().message).toBe("input: bytes are detached");
    expect(new DetachedBytesError("input: bytes changed during the copy").message).toBe("input: bytes changed during the copy");
  });
});

describe("pair open: the AAD", () => {
  test("the vector IDs give the vector AAD, and another request gives its own", () => {
    const { codec, calls } = standIn();
    expect(toHex(pairAad(codec, sealText("user_id"), sealText("request_id")))).toBe(sealText("aad"));
    expect(toHex(pairAad(codec, sealText("user_id"), sealText("request_id_other")))).toBe(toHex(seal("aad_other_request")));
    expect(calls).toEqual(["checkPairIds", "checkPairIds"]);
  });

  test("a refused ID pair writes nothing, and a codec that lets a bad length through fails closed", () => {
    const { codec } = standIn();
    let thrown: unknown;
    try {
      pairAad(codec, "user 1", sealText("request_id"));
    } catch (error) {
      thrown = error;
    }
    expect(thrown).toBe("aad_id");
    const lax = { checkPairIds() {} };
    expect(() => pairAad(lax, "", "r")).toThrow("input: ");
    expect(() => pairAad(lax, "u".repeat(129), "r")).toThrow("input: ");
    expect(toHex(pairAad(lax, "u".repeat(128), "r".repeat(128))).length).toBe((23 + 3 + 256) * 2);
  });
});

describe("pair open: the Web Crypto half and the order (stand-in codec)", () => {
  test("sealed.txt opens from the account key to the vector's IXP1, and the plaintext is zeroed after", async () => {
    const { codec, calls, handed } = standIn();
    const opened = await openPairSeal(codec, await vectorDek(), sealedField("sealed"), vectorRequest());
    expectVectorPayload(opened);
    expect(calls).toEqual(["checkPairIds", "checkSealedLength", "checkPairPlaintext"]);
    expect(handed[0]!.every((b) => b === 0)).toBe(true);
  });

  test("a refusing plaintext check keeps its reason, and the plaintext is still zeroed", async () => {
    const { codec, handed } = standIn("nonce_mismatch");
    expect(await refusal(openPairSeal(codec, await vectorDek(), sealedField("sealed"), vectorRequest()))).toBe("nonce_mismatch");
    expect(handed.length).toBe(1);
    expect(handed[0]!.every((b) => b === 0)).toBe(true);
  });

  test("aad_id stops before the length check and any crypto", async () => {
    const { codec, calls } = standIn();
    const open = openPairSeal(codec, await vectorDek(), sealedField("sealed"), vectorRequest({ userId: "user 1" }));
    expect(await refusal(open)).toBe("aad_id");
    expect(calls).toEqual(["checkPairIds"]);
  });

  test("sealed_length stops before any crypto, on both bounds", async () => {
    // Too short: the codec's check on the private copy refuses it.
    for (const length of [0, 377]) {
      const { codec, calls } = standIn();
      expect(await refusal(openPairSeal(codec, await vectorDek(), new Uint8Array(length), vectorRequest()))).toBe("sealed_length");
      expect(calls).toEqual(["checkPairIds", "checkSealedLength"]);
    }
    // Too long: the preflight refuses it before any copy is made or any codec length call.
    for (const length of [47_483, 1 << 20]) {
      const { codec, calls } = standIn();
      expect(await refusal(openPairSeal(codec, await vectorDek(), new Uint8Array(length), vectorRequest()))).toBe("sealed_length");
      expect(calls).toEqual(["checkPairIds"]);
    }
  });

  test("every crypto failure is seal_open, and the plaintext check is never reached", async () => {
    const sealed = sealedField("sealed");
    const cases: [string, Promise<Uint8Array<ArrayBuffer>> | Uint8Array<ArrayBuffer>, PairRequest, Promise<CryptoKey>][] = [
      ["another request's seal", sealedField("sealed_other_request"), vectorRequest(), vectorDek()],
      ["this seal under another request", sealed, vectorRequest({ requestId: sealText("request_id_other") }), vectorDek()],
      ["another account key", sealed, vectorRequest(), importPairingDek(new Uint8Array(32).fill(7))],
      ["the tag cut short", sealed.slice(0, sealed.length - 1), vectorRequest(), vectorDek()],
    ];
    for (const at of [0, 31, 32, 43, 44, 200, sealed.length - 1]) {
      const bad = sealed.slice();
      bad[at] = (bad[at] ?? 0) ^ 1;
      cases.push([`byte ${at} flipped`, bad, vectorRequest(), vectorDek()]);
    }
    for (const [name, bytes, request, dek] of cases) {
      const { codec, calls } = standIn();
      expect([name, await refusal(openPairSeal(codec, await dek, await bytes, request))]).toEqual([name, "seal_open"]);
      expect(calls).not.toContain("checkPairPlaintext");
    }
  });

  test("the open decrypts the bytes it checked, even if the caller's buffer changes", async () => {
    const { codec, lengthChecked } = standIn();
    const sealed = sealedField("sealed");
    const open = openPairSeal(codec, await vectorDek(), sealed, vectorRequest());
    sealed.fill(0);
    expectVectorPayload(await open);
    // Only the private copy reaches the codec: a different object of the same length.
    expect(lengthChecked.length).toBe(1);
    expect(lengthChecked[0]).not.toBe(sealed);
    expect(lengthChecked[0]!.byteLength).toBe(sealed.byteLength);
  });

  test("a view whose ArrayBuffer is changed through another alias after the call still opens what was checked", async () => {
    const { codec } = standIn();
    const backing = new ArrayBuffer(sealedField("sealed").length);
    const sealed = new Uint8Array(backing);
    sealed.set(sealedField("sealed"));
    const open = openPairSeal(codec, await vectorDek(), sealed, vectorRequest());
    new Uint8Array(backing).fill(0);
    expectVectorPayload(await open);
  });

  test("the private copy never goes through species, even if the realm's Uint8Array species is changed", async () => {
    // With Uint8Array[Symbol.species] pointing at the caller's buffer, `slice()` of a plain array
    // would return a view the caller can rewrite; the constructor copy ignores species.
    const kept = new ArrayBuffer(sealedField("sealed").length);
    Object.defineProperty(Uint8Array, Symbol.species, {
      configurable: true,
      get: () =>
        function () {
          return new Uint8Array(kept);
        },
    });
    try {
      const { codec } = standIn();
      const sealed = sealedField("sealed");
      new Uint8Array(kept).set(sealed);
      const open = openPairSeal(codec, await vectorDek(), sealed, vectorRequest());
      new Uint8Array(kept).fill(0);
      expectVectorPayload(await open);
    } finally {
      delete (Uint8Array as unknown as Record<symbol, unknown>)[Symbol.species];
    }
    expect(Object.hasOwn(Uint8Array, Symbol.species)).toBe(false);
  });

  test("anything but a plain Uint8Array is an input error, before any codec call or crypto", async () => {
    const real = sealedField("sealed");
    // A large array that reports a valid length: the codec reads only byteLength.
    const lying = new Uint8Array(10_000_000);
    lying.set(real);
    Object.defineProperty(lying, "byteLength", { value: real.length });
    const lyingLength = new Uint8Array(real);
    Object.defineProperty(lyingLength, "length", { value: 400 });
    /** A subclass, which could override the getters on its own prototype. */
    class Bytes extends Uint8Array {}
    // A Proxy over a real array: instanceof, the prototype and own-property lookups all forward
    // to the target, and its `slice` hands back a 10 MB array that claims 500 bytes.
    const huge = new Uint8Array(10_000_000);
    Object.defineProperty(huge, "byteLength", { value: 500 });
    const proxied = new Proxy(new Uint8Array(real), {
      get: (target, key) => (key === "slice" || key === "subarray" ? () => huge : Reflect.get(target, key)),
    });
    // An own constructor whose species makes slice/subarray return a view over a buffer the caller
    // keeps and can rewrite after the call.
    const kept = new ArrayBuffer(real.length);
    /** A species that ignores the requested length and views the caller's buffer. */
    class Kept extends Uint8Array {
      static get [Symbol.species]() {
        return function () {
          return new Uint8Array(kept);
        };
      }
    }
    const speciesSteered = new Uint8Array(real);
    Object.defineProperty(speciesSteered, "constructor", { value: Kept });
    const cases: [string, unknown][] = [
      ["own byteLength over a large array", lying],
      ["own length", lyingLength],
      ["an ArrayBuffer, which a view would alias", real.slice().buffer],
      ["a DataView", new DataView(real.slice().buffer)],
      ["a subclass", new Bytes(real)],
      ["a plain array", Array.from(real)],
      ["a Proxy over a real array", proxied],
      ["a bare Proxy", new Proxy(new Uint8Array(real), {})],
      ["an own constructor steering species", speciesSteered],
    ];
    for (const [name, sealed] of cases) {
      const { codec, calls } = standIn();
      expect([name, await refusal(openPairSeal(codec, await vectorDek(), sealed as Uint8Array, vectorRequest()))]).toEqual([
        name,
        "input: sealed payload is not a plain Uint8Array",
      ]);
      expect([name, calls]).toEqual([name, []]);
    }
  });

  test("the caller's own nonce, digest and stored floor are checked before any codec call", async () => {
    const requests: [string, PairRequest][] = [
      ["short nonce", vectorRequest({ nonce: new Uint8Array(31) })],
      ["long digest", vectorRequest({ passkeyDigest: new Uint8Array(33) })],
      ["stored digest short", vectorRequest({ storedFloor: { generation: 3n, digest: new Uint8Array(31) } })],
      ["stored generation a number", vectorRequest({ storedFloor: { generation: 3 as unknown as bigint, digest: new Uint8Array(32) } })],
    ];
    for (const [name, request] of requests) {
      const { codec, calls } = standIn();
      const reason = await refusal(openPairSeal(codec, await vectorDek(), sealedField("sealed"), request));
      expect([name, reason.startsWith("input: ")]).toEqual([name, true]);
      expect([name, calls]).toEqual([name, []]);
    }
  });

  test("an account key that is not an HKDF key for deriveKey only is an input error, before anything else", async () => {
    const raw = seal("account_dek");
    // Web Crypto refuses an extractable HKDF key on import, so only usage and algorithm can be wrong.
    const keys = [
      await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits"]),
      await crypto.subtle.importKey("raw", raw, "HKDF", false, ["deriveBits", "deriveKey"]),
      await crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["decrypt"]),
    ];
    for (const key of keys) {
      const { codec, calls } = standIn();
      expect(await refusal(openPairSeal(codec, key, sealedField("sealed"), vectorRequest()))).toStartWith("input: ");
      expect(calls).toEqual([]);
    }
    expect(await refusal(importPairingDek(new Uint8Array(31)))).toStartWith("input: ");
  });
});

/**
 * Make every `Uint8Array`'s `buffer` and `byteLength` lie, as a hostile script in the page could,
 * and return the undo. The lie points at storage full of 0xee.
 */
function lieAboutBuffers(): () => void {
  const other = new ArrayBuffer(65536);
  new Uint8Array(other).fill(0xee);
  Object.defineProperty(Uint8Array.prototype, "buffer", { configurable: true, get: () => other });
  Object.defineProperty(Uint8Array.prototype, "byteLength", { configurable: true, get: () => 65536 });
  return () => {
    Reflect.deleteProperty(Uint8Array.prototype, "buffer");
    Reflect.deleteProperty(Uint8Array.prototype, "byteLength");
  };
}

/** What a plaintext check was handed, as hex and values, at the moment it was called. */
interface SeenExpectations {
  nonce: string;
  passkeyDigest: string;
  storedGeneration: bigint | undefined;
  storedDigest: string | undefined;
}

/** A codec that accepts the vector and records what its plaintext check was handed. */
function recordingCodec(seen: SeenExpectations[], onCheck: () => void = () => {}): PairCodec {
  const { codec } = standIn();
  return {
    ...codec,
    checkPairPlaintext(_plaintext, nonce, passkeyDigest, storedGeneration, storedDigest) {
      seen.push({
        nonce: toHex(nonce),
        passkeyDigest: toHex(passkeyDigest),
        storedGeneration,
        storedDigest: storedDigest === undefined ? undefined : toHex(storedDigest),
      });
      onCheck();
      return true;
    },
  };
}

describe("pair open: what is checked and read is fixed at entry", () => {
  test("buffer and byteLength getters changed after the plaintext check do not change the fields", async () => {
    let undo: (() => void) | undefined;
    const codec = recordingCodec([], () => {
      undo = lieAboutBuffers();
    });
    let opened: OpenedPair;
    try {
      opened = await openPairSeal(codec, await vectorDek(), sealedField("sealed"), vectorRequest());
    } finally {
      undo?.();
    }
    expect(undo).toBeDefined();
    expectVectorPayload(opened);
  });

  test("the IXP1 reader ignores lying getters too", () => {
    const ixp1 = payload("ixp1");
    const undo = lieAboutBuffers();
    let opened: OpenedPair;
    try {
      opened = readPairPayload(ixp1, true);
    } finally {
      undo();
    }
    expectVectorPayload(opened);
  });

  test("changing the request while the open awaits Web Crypto changes nothing the codec checks", async () => {
    const seen: SeenExpectations[] = [];
    const storedDigest = payload("passkey_digest");
    const request = vectorRequest({ storedFloor: { generation: 3n, digest: storedDigest } });
    const want: SeenExpectations = {
      nonce: toHex(payload("nonce")),
      passkeyDigest: toHex(payload("passkey_digest")),
      storedGeneration: 3n,
      storedDigest: toHex(storedDigest),
    };
    const open = openPairSeal(recordingCodec(seen), await vectorDek(), sealedField("sealed"), request);
    // The open is now awaiting HKDF: recycle every buffer and property it was given.
    request.nonce.fill(0);
    request.passkeyDigest.fill(1);
    storedDigest.fill(2);
    request.storedFloor = { generation: 99n, digest: new Uint8Array(32) };
    request.nonce = new Uint8Array(32).fill(3);
    request.userId = "user_other";
    expectVectorPayload(await open);
    expect(seen).toEqual([want]);
  });

  test("each request property is read exactly once", async () => {
    const reads = new Map<string, number>();
    const base = vectorRequest({ storedFloor: { generation: 3n, digest: payload("passkey_digest") } });
    const counted = (target: object) =>
      new Proxy(target, {
        get(object, key, receiver) {
          if (typeof key === "string") reads.set(key, (reads.get(key) ?? 0) + 1);
          return Reflect.get(object, key, receiver);
        },
      });
    const request = counted({ ...base, storedFloor: counted({ ...base.storedFloor! }) }) as PairRequest;
    expectVectorPayload(await openPairSeal(recordingCodec([]), await vectorDek(), sealedField("sealed"), request));
    expect(Object.fromEntries(reads)).toEqual({
      userId: 1,
      requestId: 1,
      nonce: 1,
      passkeyDigest: 1,
      storedFloor: 1,
      generation: 1,
      digest: 1,
    });
  });

  test("IDs that are not primitive strings are input errors, before any codec call", async () => {
    const twoFaced = { toString: () => sealText("user_id"), length: 1, 0: "u" };
    for (const userId of [new String(sealText("user_id")), twoFaced]) {
      const { codec, calls } = standIn();
      const request = vectorRequest({ userId: userId as unknown as string });
      expect(await refusal(openPairSeal(codec, await vectorDek(), sealedField("sealed"), request))).toBe("input: IDs are not strings");
      expect(calls).toEqual([]);
      expect(() => pairAad(codec, userId as unknown as string, sealText("request_id"))).toThrow("input: IDs are not strings");
      expect(calls).toEqual([]);
    }
  });
});

describe("pair open: only real Uint8Arrays, only private copies reach the codec", () => {
  /** `view` with its prototype set to `Uint8Array.prototype`: it passes every prototype test. */
  const disguised = (view: object) => Object.setPrototypeOf(view, Uint8Array.prototype) as Uint8Array<ArrayBuffer>;

  test("a disguised DataView, Uint16Array, Int8Array or Uint8ClampedArray is an input error, before any codec call", async () => {
    const views = (bytes: number) => [
      disguised(new DataView(new ArrayBuffer(bytes))),
      disguised(new Uint16Array(bytes / 2).fill(257)),
      disguised(new Int8Array(bytes)),
      disguised(new Uint8ClampedArray(bytes)),
    ];
    for (const sealed of views(sealedField("sealed").length)) {
      const { codec, calls } = standIn();
      expect(await refusal(openPairSeal(codec, await vectorDek(), sealed, vectorRequest()))).toBe("input: sealed payload is not a plain Uint8Array");
      expect(calls).toEqual([]);
    }
    for (const nonce of views(32)) {
      const { codec, calls } = standIn();
      expect(await refusal(openPairSeal(codec, await vectorDek(), sealedField("sealed"), vectorRequest({ nonce })))).toBe("input: nonce is not 32 bytes");
      expect(calls).toEqual([]);
    }
    for (const digest of views(32)) {
      const { codec, calls } = standIn();
      const request = vectorRequest({ storedFloor: { generation: 3n, digest } });
      expect(await refusal(openPairSeal(codec, await vectorDek(), sealedField("sealed"), request))).toBe("input: stored passkey floor is malformed");
      expect(calls).toEqual([]);
    }
    for (const ixp1 of views(payload("ixp1").length)) {
      expect(() => readPairPayload(ixp1, true)).toThrow("input: pairing payload is not a plain Uint8Array");
    }
  });

  test("a detached sealed payload is the static input refusal as a PairOpenError, before the codec's length check", async () => {
    const sealed = sealedField("sealed");
    structuredClone(sealed.buffer, { transfer: [sealed.buffer] });
    const { codec, calls } = standIn();
    expect(await refusal(openPairSeal(codec, await vectorDek(), sealed, vectorRequest()))).toBe("input: bytes are detached");
    expect(calls).toEqual(["checkPairIds"]);
  });
});

/** The real codec's exports, when the vendor build has them. */
type RealCodec = PairCodec;
/** The vendor module, looked at by name so an older vendor build still loads. */
const vendor = peer as unknown as Partial<RealCodec> & Pick<typeof peer, "default">;
/** Whether the vendor build exports the first-anchor pairing checks. */
const hasCodec =
  typeof vendor.checkPairIds === "function" &&
  typeof vendor.checkSealedLength === "function" &&
  typeof vendor.checkPairPlaintext === "function" &&
  // FA2 r3: the plaintext check returns the floor flag, not a getter class.
  typeof (peer as Record<string, unknown>).OpenedPairPayload !== "function";
/** Set by the build host after it rebuilds the vendor files: a missing export is then a failure. */
const required = process.env.INFRATERNAL_REQUIRE_PAIR_CODEC === "1";

test("the real pairing codec is in the vendor build when the build host requires it", () => {
  if (required) expect(hasCodec).toBe(true);
});

describe.skipIf(!hasCodec)("pair open: the whole chain with the real codec", () => {
  /** The real exports, bound once the module is initialised. */
  let real: RealCodec;

  beforeAll(async () => {
    const wasm = await Bun.file(new URL("../vendor/infraternal_browser_peer_bg.wasm", import.meta.url)).arrayBuffer();
    await vendor.default({ module_or_path: wasm });
    real = vendor as RealCodec;
  });

  test("the positive vector opens to its anchor record, floors and passkey generation", async () => {
    const opened = await openPairSeal(real, await vectorDek(), sealedField("sealed"), vectorRequest());
    expectVectorPayload(opened);
    expect(opened.takePasskeyFloor).toBe(true);
  });

  test("the AAD is the vector's, including the 128-byte IDs; every refused ID pair is aad_id", async () => {
    expect(toHex(pairAad(real, sealText("user_id"), sealText("request_id")))).toBe(sealText("aad"));
    const decode = (hex: string) => new TextDecoder().decode(fromHex(hex));
    for (const line of sectionLines("refused_aad_ids")) {
      const f = fields(line);
      if (line.startsWith("accept_aad_128_bytes")) {
        expect(toHex(pairAad(real, "u".repeat(128), "u".repeat(128)))).toBe(f.get("aad")!);
        continue;
      }
      const request = vectorRequest({ userId: decode(f.get("user_id")!), requestId: decode(f.get("request_id")!) });
      expect([line.split(" ")[0], await refusal(openPairSeal(real, await vectorDek(), sealedField("sealed"), request))]).toEqual([
        line.split(" ")[0],
        f.get("reason")!,
      ]);
    }
  });

  test("lengths: refused ones are sealed_length; accepted ones get past it to seal_open", async () => {
    for (const line of sectionLines("sealed_lengths")) {
      const [key, value] = line.split(" ")[0]!.split("=") as [string, string];
      const reason = key === "accept_sealed_length" ? "seal_open" : fields(line).get("reason")!;
      expect([line, await refusal(openPairSeal(real, await vectorDek(), new Uint8Array(Number(value)), vectorRequest()))]).toEqual([
        line,
        reason,
      ]);
    }
  });

  test("seal_open: another request's seal, another request, another key, a flipped byte", async () => {
    const sealed = sealedField("sealed");
    const bad = sealed.slice();
    bad[100] = (bad[100] ?? 0) ^ 1;
    const other = importPairingDek(new Uint8Array(32).fill(7));
    expect(await refusal(openPairSeal(real, await vectorDek(), sealedField("sealed_other_request"), vectorRequest()))).toBe("seal_open");
    expect(
      await refusal(openPairSeal(real, await vectorDek(), sealed, vectorRequest({ requestId: sealText("request_id_other") }))),
    ).toBe("seal_open");
    expect(await refusal(openPairSeal(real, await other, sealed, vectorRequest()))).toBe("seal_open");
    expect(await refusal(openPairSeal(real, await vectorDek(), bad, vectorRequest()))).toBe("seal_open");
  });

  test("every refused IXP1, sealed under the vector key, is refused with its reason", async () => {
    for (const line of sectionLines("refused_pair_payloads")) {
      const f = fields(line);
      const sealed = await sealUnderVector(fromHex(f.get("bytes")!));
      // A payload too short to seal into the length bounds stops at check 2, as in the Rust open.
      const reason = sealed.length < 378 || sealed.length > 47_482 ? "sealed_length" : f.get("reason")!;
      expect([line.split(" ")[0], await refusal(openPairSeal(real, await vectorDek(), sealed, vectorRequest()))]).toEqual([
        line.split(" ")[0],
        reason,
      ]);
    }
  });

  test("the request's own nonce and the served manifest digest must match", async () => {
    const nonce = payload("nonce");
    nonce[0] = (nonce[0] ?? 0) ^ 1;
    const digest = payload("passkey_digest");
    digest[31] = (digest[31] ?? 0) ^ 1;
    const sealed = sealedField("sealed");
    expect(await refusal(openPairSeal(real, await vectorDek(), sealed, vectorRequest({ nonce })))).toBe("nonce_mismatch");
    expect(await refusal(openPairSeal(real, await vectorDek(), sealed, vectorRequest({ passkeyDigest: digest })))).toBe(
      "passkey_digest_mismatch",
    );
    expect(await refusal(openPairSeal(real, await vectorDek(), sealed, vectorRequest({ nonce: new Uint8Array(31) })))).toStartWith(
      "input: ",
    );
  });

  test("each passkey floor merge, and the conflict", async () => {
    const digests: Record<string, Uint8Array> = {
      a: fromHex(vectorField(vectors, "passkey_floor_merge", "digest_a")),
      b: fromHex(vectorField(vectors, "passkey_floor_merge", "digest_b")),
    };
    const lines = sectionLines("passkey_floor_merge").filter((line) => line.startsWith("merge ") || line.startsWith("refuse_merge "));
    expect(lines.length).toBe(5);
    for (const line of lines) {
      const f = fields(line);
      // Every row receives the vector payload's floor, 3:a.
      expect(f.get("received")).toBe("3:a");
      const stored = f.get("stored")!;
      const [generation, name] = stored.split(":");
      const request = vectorRequest(
        stored === "none" ? {} : { storedFloor: { generation: BigInt(generation!), digest: digests[name!]! } },
      );
      const open = openPairSeal(real, await vectorDek(), sealedField("sealed"), request);
      if (line.startsWith("refuse_merge ")) {
        expect([line, await refusal(open)]).toEqual([line, f.get("reason")!]);
        continue;
      }
      const opened = await open;
      expect([line, opened.takePasskeyFloor]).toEqual([line, f.get("result") === "take_received"]);
    }
  });
});
